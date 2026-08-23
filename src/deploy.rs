//! `deploy` — package the current binary + a ready-to-run cluster config for
//! a brand new node and ship it to another machine over ssh/scp, so the only
//! step left there is running the generated `start.sh`.
//!
//! Without this, adding a node is three separate manual steps: `join` on the
//! new machine (copying the swarm/object/admin-verify keys there by hand),
//! `add-peer` here, and getting the binary onto the new machine some other
//! way. `deploy` does all of it from the admin's own machine in one command:
//! it mints the new node's identity locally (so its PeerId is known and can
//! be registered in the same config version that gets shipped, instead of a
//! second join/add-peer round trip once it's reachable), then scp's identity
//! + signed config + binary + a start script over.
//!
//! The local `cluster.toml` (the copy on THIS machine) is only updated after
//! the copy to the remote host has actually succeeded — a failed scp leaves
//! nothing new registered locally, so a retry starts clean instead of piling
//! up peer entries nothing was ever delivered for.

use crate::config::{ClusterConfig, PeerEntry};
use crate::{arg_value, identity, Paths};
use anyhow::{anyhow, Context, Result};
use rand::RngCore;
use std::process::Command;

fn run_checked(cmd: &mut Command, what: &str) -> Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("running {what} (is it installed and on PATH?)"))?;
    if !status.success() {
        return Err(anyhow!("{what} failed (exit status {status})"));
    }
    Ok(())
}

/// Single-quote `s` for embedding in a command string that a remote shell
/// (via `ssh host '<cmd>'`) will parse — only needed for the one path we
/// hand to a remote shell instead of passing as a separate argv entry.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn cmd_deploy(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let ip = arg_value(args, "--deploy-ip", None).or_else(|_| arg_value(args, "--ip", None))?;
    let remote_path = arg_value(args, "--remote-path", None)?;
    let ssh_user = arg_value(args, "--ssh-user", None).ok();
    let ssh_port = arg_value(args, "--ssh-port", Some("22"))?;
    let listen_port = arg_value(args, "--listen-port", Some("4001"))?;
    let api_port = arg_value(args, "--api-port", Some("8787"))?;
    let api_token = arg_value(args, "--api-token", None).ok();
    let self_addr = arg_value(args, "--self-addr", None).ok();
    // The remote node generates (and reuses across its own restarts) its
    // own self-signed cert the first time start.sh runs `run` — nothing to
    // stage or ship for it here, just pass the flag through.
    let tls_self_signed = args.iter().any(|a| a == "--tls-self-signed");

    let paths = Paths::new(&data_dir);
    let admin_key = identity::load_or_generate_signing_key(&paths.admin_key).context(
        "deploy requires admin.key to be present (run `init` first, on the admin's machine)",
    )?;
    let node_key = identity::load_or_generate_node_key(&paths.node_key)?;
    let local_peer_id = libp2p::PeerId::from(node_key.public()).to_string();

    let cfg = ClusterConfig::load(&paths.config)?;
    cfg.verify()
        .context("existing config's signature doesn't verify — refusing to build on it")?;

    // Stage everything under this node's own data-dir; wiped and rebuilt
    // fresh every run so a retry after a failed copy doesn't ship a stale
    // identity alongside a newly-generated one.
    let staging = paths.root.join("deploy-staging").join(&ip);
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).with_context(|| format!("creating {}", staging.display()))?;

    let remote_identity_path = staging.join("node_identity.key");
    let remote_node_key = identity::load_or_generate_node_key(&remote_identity_path)?;
    let remote_peer_id = libp2p::PeerId::from(remote_node_key.public()).to_string();

    if cfg.peers.iter().any(|p| p.peer_id == remote_peer_id) {
        // Astronomically unlikely (fresh ed25519 key collision) — but if it
        // ever fires, failing loudly beats silently overwriting a peer.
        return Err(anyhow!("generated peer id {remote_peer_id} already registered — retry"));
    }

    let mut staged_cfg = cfg.clone();
    let remote_addr = format!("/ip4/{ip}/tcp/{listen_port}");
    staged_cfg.peers.push(PeerEntry {
        peer_id: remote_peer_id.clone(),
        addr: remote_addr.clone(),
    });
    let self_registered = match &self_addr {
        Some(self_addr) if !staged_cfg.peers.iter().any(|p| p.peer_id == local_peer_id) => {
            staged_cfg.peers.push(PeerEntry {
                peer_id: local_peer_id.clone(),
                addr: self_addr.clone(),
            });
            true
        }
        _ => false,
    };
    staged_cfg.version += 1;
    staged_cfg.sign(&admin_key);
    staged_cfg.save(&staging.join("cluster.toml"))?;

    let current_exe = std::env::current_exe().context("locating the currently running binary")?;
    let staged_binary = staging.join("rym-storage");
    std::fs::copy(&current_exe, &staged_binary).with_context(|| {
        format!("copying {} to {}", current_exe.display(), staged_binary.display())
    })?;

    let api_token = api_token.unwrap_or_else(|| {
        let mut buf = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut buf);
        hex::encode(buf)
    });
    let tls_flag_line = if tls_self_signed { " \\\n  --tls-self-signed" } else { "" };
    let start_script = format!(
        "#!/bin/sh\n\
         # Generated by `rym-storage deploy`. Identity + signed cluster config are\n\
         # already alongside this script — this just starts the node.\n\
         set -e\n\
         cd \"$(dirname \"$0\")\"\n\
         export RYM_API_TOKEN=\"{api_token}\"\n\
         exec ./rym-storage run --data-dir . \\\n\
         \x20 --listen /ip4/0.0.0.0/tcp/{listen_port} \\\n\
         \x20 --api-listen 0.0.0.0:{api_port}{tls_flag_line}\n"
    );
    std::fs::write(staging.join("start.sh"), start_script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged_binary, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(staging.join("start.sh"), std::fs::Permissions::from_mode(0o700))?;
    }

    let host = match &ssh_user {
        Some(user) => format!("{user}@{ip}"),
        None => ip.clone(),
    };

    run_checked(
        Command::new("ssh")
            .args(["-p", &ssh_port])
            .arg(&host)
            .arg(format!("mkdir -p {}", shell_quote(&remote_path))),
        "ssh mkdir -p on the remote host",
    )
    .context("could not prepare the remote directory — check ssh access to the host first")?;

    run_checked(
        Command::new("scp")
            .args(["-P", &ssh_port])
            .arg("-p") // preserve mode bits, so rym-storage/start.sh land executable
            .arg(&staged_binary)
            .arg(staging.join("cluster.toml"))
            .arg(&remote_identity_path)
            .arg(staging.join("start.sh"))
            .arg(format!("{host}:{remote_path}/")),
        "scp to the remote host",
    )?;

    // Only now — copy confirmed on the remote end — persist the peer
    // addition locally. A `run`ning node on this data-dir already polls
    // cluster.toml for changes (see reload_config_from_disk) and will pick
    // this up the same way it picks up a plain `add-peer`.
    staged_cfg.save(&paths.config)?;
    let _ = std::fs::remove_dir_all(&staging);

    println!("Deployed to {host}:{remote_path}");
    println!("  new node peer id : {remote_peer_id}");
    println!("  registered addr  : {remote_addr}  (cluster config now at version {})", staged_cfg.version);
    println!("  api token        : {api_token}");
    println!(
        "  TLS              : {}",
        if tls_self_signed { "self-signed (generated on first start)" } else { "none — plain HTTP, pass --tls-self-signed to change that" }
    );
    println!();
    println!("Start it with:");
    println!("  ssh {host} {}/start.sh", shell_quote(&remote_path));
    println!();
    println!(
        "It comes up already a cluster member — no join/add-peer needed there — and will \
         start fetching+materializing every registered dataset automatically once it connects \
         back to this node (or any other member)."
    );
    if self_registered {
        println!(
            "Also registered this node's own address ({}) in the peer list, since it was missing.",
            self_addr.as_deref().unwrap_or_default()
        );
    } else if !staged_cfg.peers.iter().any(|p| p.peer_id == local_peer_id) {
        println!(
            "⚠ this node ({local_peer_id}) is still not itself in the peer list — pass \
             --self-addr <this node's dialable multiaddr> so the new node (and any other peer) \
             can dial back to it."
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::shell_quote;

    #[test]
    fn shell_quote_wraps_plain_string() {
        assert_eq!(shell_quote("/opt/rym-storage"), "'/opt/rym-storage'");
    }

    #[test]
    fn shell_quote_escapes_embedded_single_quotes() {
        // A remote shell parsing this back must see the literal string
        // `it's/rym` as a single argument, not have the quote terminate
        // the string early.
        let quoted = shell_quote("it's/rym");
        assert_eq!(quoted, "'it'\\''s/rym'");
    }

    #[test]
    fn shell_quote_survives_a_real_shell_round_trip() {
        let path = "a weird 'path'/with spaces";
        let quoted = shell_quote(path);
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf %s {quoted}"))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap(), path);
    }
}
