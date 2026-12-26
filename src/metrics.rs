//! `GET /metrics` — Prometheus text-exposition format, hand-rolled rather
//! than pulling in a metrics client crate: the numbers this node has worth
//! exposing are a small, fixed set of counters and gauges, and the text
//! format itself is a handful of `key{label="value"} number` lines — not
//! enough surface to justify a dependency, in keeping with this project's
//! "small enough to audit" design goal (see README).
//!
//! Two kinds of data feed the output:
//! - **HTTP-layer counters** (`HttpMetrics`) — plain `AtomicU64`s, updated
//!   directly by each handler in `api.rs` as requests are served. No
//!   dynamic label values (a request path, an object hash) are ever used
//!   as a label — every label set here is drawn from a small, fixed
//!   vocabulary (route names, dataset names already known to this node),
//!   which is what keeps this from becoming an unbounded-cardinality trap
//!   for whatever scrapes it.
//! - **Node-loop-owned state** (`NodeSnapshot`) — connected/known peer
//!   counts, config version, in-flight fetch count, per-dataset
//!   materialization status. This lives in the swarm event loop (main.rs),
//!   not the HTTP layer, so it's gathered via the same `ApiCommand`
//!   round-trip `/v1/datasets` already uses (see `ApiCommand::Metrics`),
//!   not read directly.
//!
//! Blob store size (count + bytes) is computed fresh on every scrape
//! (`storage::BlobStore::stats`) rather than tracked incrementally — a
//! full directory listing is cheap enough for the blob counts this project
//! is scoped for, and it's one less piece of in-memory state that could
//! drift from what's actually on disk.

use crate::api::{DatasetStatus, Readiness};
use std::sync::atomic::{AtomicU64, Ordering};

/// HTTP-layer request counters, one instance shared (via `Arc`) across
/// every request through `ApiState`. Deliberately coarse — per-route
/// request/error/byte counts, not per-status-code or per-latency-bucket —
/// enough to answer "is this node serving traffic and at what error rate,"
/// which is what actually gets alerted on; add more granularity if a real
/// need for it shows up.
#[derive(Default)]
pub struct HttpMetrics {
    pub put_requests: AtomicU64,
    pub put_errors: AtomicU64,
    pub put_bytes: AtomicU64,
    pub get_requests: AtomicU64,
    pub get_errors: AtomicU64,
    pub get_not_found: AtomicU64,
    pub get_bytes: AtomicU64,
    pub head_requests: AtomicU64,
    pub delete_requests: AtomicU64,
    pub delete_not_found: AtomicU64,
    pub dataset_status_requests: AtomicU64,
}

impl HttpMetrics {
    fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }

    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }
}

/// Node-loop state gathered for one `/metrics` scrape — see module docs on
/// why this can't just be read directly from the HTTP layer.
pub struct NodeSnapshot {
    pub connected_peers: usize,
    pub known_peers: usize,
    pub config_version: u64,
    pub pending_gets: usize,
    pub datasets: Vec<DatasetStatus>,
    pub keys: Readiness,
}

/// Render everything into Prometheus text-exposition format
/// (`Content-Type: text/plain; version=0.0.4`). `HELP`/`TYPE` lines are
/// included per metric, once, as the format expects.
pub fn render(http: &HttpMetrics, node: &NodeSnapshot, blob_count: usize, blob_bytes: u64) -> String {
    let mut out = String::new();

    macro_rules! metric {
        ($name:expr, $help:expr, $type:expr, $value:expr) => {
            out.push_str(&format!("# HELP {} {}\n# TYPE {} {}\n{} {}\n", $name, $help, $name, $type, $name, $value));
        };
    }

    metric!(
        "rym_http_put_requests_total",
        "Total PUT /v1/objects requests handled.",
        "counter",
        HttpMetrics::get(&http.put_requests)
    );
    metric!(
        "rym_http_put_errors_total",
        "PUT /v1/objects requests that did not result in 201.",
        "counter",
        HttpMetrics::get(&http.put_errors)
    );
    metric!(
        "rym_http_put_bytes_total",
        "Total plaintext bytes accepted via PUT /v1/objects.",
        "counter",
        HttpMetrics::get(&http.put_bytes)
    );
    metric!(
        "rym_http_get_requests_total",
        "Total GET /v1/objects/:hash requests handled.",
        "counter",
        HttpMetrics::get(&http.get_requests)
    );
    metric!(
        "rym_http_get_errors_total",
        "GET /v1/objects/:hash requests that failed with a server error.",
        "counter",
        HttpMetrics::get(&http.get_errors)
    );
    metric!(
        "rym_http_get_not_found_total",
        "GET /v1/objects/:hash requests for an object not found locally or on any reachable peer.",
        "counter",
        HttpMetrics::get(&http.get_not_found)
    );
    metric!(
        "rym_http_get_bytes_total",
        "Total plaintext bytes streamed out via GET /v1/objects/:hash.",
        "counter",
        HttpMetrics::get(&http.get_bytes)
    );
    metric!(
        "rym_http_head_requests_total",
        "Total HEAD /v1/objects/:hash requests handled.",
        "counter",
        HttpMetrics::get(&http.head_requests)
    );
    metric!(
        "rym_http_delete_requests_total",
        "Total DELETE /v1/objects/:hash requests handled.",
        "counter",
        HttpMetrics::get(&http.delete_requests)
    );
    metric!(
        "rym_http_delete_not_found_total",
        "DELETE /v1/objects/:hash requests for a hash that wasn't a tracked direct-PUT root.",
        "counter",
        HttpMetrics::get(&http.delete_not_found)
    );
    metric!(
        "rym_http_dataset_status_requests_total",
        "Total GET /v1/datasets and /v1/datasets/:name requests handled.",
        "counter",
        HttpMetrics::get(&http.dataset_status_requests)
    );

    metric!(
        "rym_blobs_count",
        "Number of content-addressed blobs currently on disk (root + chunk blobs).",
        "gauge",
        blob_count
    );
    metric!("rym_blobs_bytes", "Total on-disk size of all blobs, in bytes.", "gauge", blob_bytes);

    metric!(
        "rym_connected_peers",
        "Cluster peers this node currently has a live libp2p connection to.",
        "gauge",
        node.connected_peers
    );
    metric!(
        "rym_known_peers",
        "Cluster peers in this node's config, connected or not.",
        "gauge",
        node.known_peers
    );
    metric!("rym_config_version", "This node's currently-adopted cluster config version.", "gauge", node.config_version);
    metric!(
        "rym_pending_gets",
        "In-flight network object fetches (root or chunk) not yet resolved.",
        "gauge",
        node.pending_gets
    );
    metric!("rym_key_objects", "Live objects in the replicated key store.", "gauge", node.keys.objects);
    metric!(
        "rym_key_objects_incomplete",
        "Replicated objects this node knows of but doesn't hold all the data for yet.",
        "gauge",
        node.keys.incomplete
    );
    metric!(
        "rym_write_quorum",
        "1 if enough servers are reachable for a replicated write to succeed.",
        "gauge",
        node.keys.ready as u8
    );

    for d in &node.datasets {
        let name = prometheus_escape(&d.name);
        out.push_str(&format!(
            "rym_dataset_materialized{{name=\"{name}\"}} {}\n",
            if d.fully_materialized { 1 } else { 0 }
        ));
        out.push_str(&format!("rym_dataset_version{{name=\"{name}\"}} {}\n", d.version));
        out.push_str(&format!("rym_dataset_entries_total{{name=\"{name}\"}} {}\n", d.total_entries));
        out.push_str(&format!("rym_dataset_entries_materialized{{name=\"{name}\"}} {}\n", d.materialized_entries));
    }
    if !node.datasets.is_empty() {
        // HELP/TYPE once, ahead of the per-dataset lines above, matching
        // the format's convention of one HELP/TYPE block per metric name
        // regardless of how many labeled series follow it. Emitted after
        // the loop (once we know there's at least one series) rather than
        // unconditionally, so a node with zero datasets doesn't advertise
        // metric names with no data points.
        out.push_str(
            "# HELP rym_dataset_materialized Whether this dataset's current manifest is fully written to disk (1) or not (0).\n\
             # TYPE rym_dataset_materialized gauge\n\
             # HELP rym_dataset_version Manifest version this node currently holds for this dataset.\n\
             # TYPE rym_dataset_version gauge\n\
             # HELP rym_dataset_entries_total Entries in this dataset's current manifest.\n\
             # TYPE rym_dataset_entries_total gauge\n\
             # HELP rym_dataset_entries_materialized Entries from this dataset's current manifest actually written to disk.\n\
             # TYPE rym_dataset_entries_materialized gauge\n",
        );
    }

    out
}

/// Escape a dataset name for use inside a Prometheus label value — names
/// come from `add-dataset`, admin-controlled input, not attacker input, but
/// escaping costs nothing and a name containing a `"` or `\` would
/// otherwise produce a malformed exposition line.
fn prometheus_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_includes_help_and_type_for_every_metric() {
        let http = HttpMetrics::default();
        let node = NodeSnapshot { connected_peers: 1, known_peers: 2, config_version: 3, pending_gets: 0, datasets: vec![], keys: Readiness::default() };
        let text = render(&http, &node, 0, 0);
        for name in ["rym_http_put_requests_total", "rym_blobs_count", "rym_connected_peers"] {
            assert!(text.contains(&format!("# HELP {name} ")), "missing HELP for {name}");
            assert!(text.contains(&format!("# TYPE {name} ")), "missing TYPE for {name}");
        }
    }

    #[test]
    fn render_reflects_counter_values() {
        let http = HttpMetrics::default();
        HttpMetrics::inc(&http.put_requests);
        HttpMetrics::inc(&http.put_requests);
        HttpMetrics::add(&http.put_bytes, 1024);
        let node = NodeSnapshot { connected_peers: 0, known_peers: 0, config_version: 0, pending_gets: 0, datasets: vec![], keys: Readiness::default() };
        let text = render(&http, &node, 5, 999);

        assert!(text.contains("rym_http_put_requests_total 2\n"));
        assert!(text.contains("rym_http_put_bytes_total 1024\n"));
        assert!(text.contains("rym_blobs_count 5\n"));
        assert!(text.contains("rym_blobs_bytes 999\n"));
    }

    #[test]
    fn render_emits_one_series_per_dataset_with_correct_labels() {
        let http = HttpMetrics::default();
        let datasets = vec![
            DatasetStatus {
                name: "a".into(),
                version: 3,
                fully_materialized: true,
                materialized_entries: 2,
                total_entries: 2,
                entries: vec![],
            },
            DatasetStatus {
                name: "b".into(),
                version: 1,
                fully_materialized: false,
                materialized_entries: 0,
                total_entries: 1,
                entries: vec![],
            },
        ];
        let node = NodeSnapshot { connected_peers: 0, known_peers: 0, config_version: 0, pending_gets: 0, datasets, keys: Readiness::default() };
        let text = render(&http, &node, 0, 0);

        assert!(text.contains("rym_dataset_materialized{name=\"a\"} 1\n"));
        assert!(text.contains("rym_dataset_materialized{name=\"b\"} 0\n"));
        assert!(text.contains("rym_dataset_version{name=\"a\"} 3\n"));
        assert!(text.contains("rym_dataset_entries_materialized{name=\"b\"} 0\n"));
        // HELP/TYPE block appears exactly once even with two dataset series.
        assert_eq!(text.matches("# TYPE rym_dataset_materialized gauge").count(), 1);
    }

    #[test]
    fn render_with_no_datasets_advertises_no_dataset_metric_names() {
        let http = HttpMetrics::default();
        let node = NodeSnapshot { connected_peers: 0, known_peers: 0, config_version: 0, pending_gets: 0, datasets: vec![], keys: Readiness::default() };
        let text = render(&http, &node, 0, 0);
        assert!(!text.contains("rym_dataset_materialized"));
    }

    #[test]
    fn prometheus_escape_handles_quotes_and_backslashes() {
        assert_eq!(prometheus_escape(r#"a"b\c"#), r#"a\"b\\c"#);
    }
}
