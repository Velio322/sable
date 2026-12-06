use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};

const BUCKETS: [f64; 6] = [0.01, 0.05, 0.1, 0.5, 1.0, 5.0];

#[derive(Debug, Default)]
struct Hist {
    buckets: [AtomicU64; 6],
    count: AtomicU64,
    sum_micros: AtomicU64,
}

#[derive(Debug, Default, Clone)]
pub struct MetricsDbSnapshot {
    pub active_connections: i64,
    pub traffic_upload_bytes: i64,
    pub traffic_download_bytes: i64,
    pub clients_total: i64,
    pub subscriptions_active: i64,
    pub revenue_total: f64,
    pub node_info: Vec<(String, String, String)>,
    pub node_net_bps: Vec<(String, f64, f64)>,
}

#[derive(Debug, Default)]
pub struct MetricsRegistry {
    requests_total: DashMap<(String, String, u16), u64>,
    durations: DashMap<(String, String), Hist>,
    node_status: DashMap<(String, String), i64>,
    node_cpu: DashMap<String, f64>,
    node_mem: DashMap<String, f64>,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_http(&self, method: &str, route: &str, status: u16, elapsed_secs: f64) {
        let mut count_entry = self
            .requests_total
            .entry((method.to_string(), route.to_string(), status))
            .or_insert(0);
        *count_entry = count_entry.saturating_add(1);
        drop(count_entry);

        let hist = self
            .durations
            .entry((method.to_string(), route.to_string()))
            .or_default();
        for (i, b) in BUCKETS.iter().enumerate() {
            if elapsed_secs <= *b {
                hist.buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        hist.count.fetch_add(1, Ordering::Relaxed);
        let micros = (elapsed_secs.max(0.0) * 1_000_000.0) as u64;
        hist.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub fn set_node_status(&self, node_id: &str, node_name: &str, online: bool) {
        self.node_status.insert(
            (node_id.to_string(), node_name.to_string()),
            if online { 1 } else { 0 },
        );
    }

    pub fn set_node_telemetry(&self, node_id: &str, cpu: f64, mem: f64) {
        self.node_cpu.insert(node_id.to_string(), cpu);
        self.node_mem.insert(node_id.to_string(), mem);
    }

    pub fn render(&self, uptime_secs: f64, snap: Option<&MetricsDbSnapshot>) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str("# HELP proxpanel_process_uptime_seconds Process uptime in seconds\n");
        out.push_str("# TYPE proxpanel_process_uptime_seconds gauge\n");
        out.push_str(&format!("proxpanel_process_uptime_seconds {uptime_secs:.3}\n"));

        out.push_str("# HELP proxpanel_http_requests_total Total HTTP requests\n");
        out.push_str("# TYPE proxpanel_http_requests_total counter\n");
        for item in self.requests_total.iter() {
            let (method, route, status) = item.key();
            let val = *item.value();
            out.push_str(&format!(
                "proxpanel_http_requests_total{{method=\"{}\",route=\"{}\",status=\"{}\"}} {}\n",
                esc_label(method),
                esc_label(route),
                status,
                val
            ));
        }

        out.push_str("# HELP proxpanel_http_request_duration_seconds HTTP request duration\n");
        out.push_str("# TYPE proxpanel_http_request_duration_seconds histogram\n");
        for item in self.durations.iter() {
            let (method, route) = item.key();
            let h = item.value();
            let m = esc_label(method);
            let r = esc_label(route);
            for (i, b) in BUCKETS.iter().enumerate() {
                let c = h.buckets[i].load(Ordering::Relaxed);
                out.push_str(&format!(
                    "proxpanel_http_request_duration_seconds_bucket{{method=\"{m}\",route=\"{r}\",le=\"{b}\"}} {c}\n"
                ));
            }
            let total = h.count.load(Ordering::Relaxed);
            let sum_secs = (h.sum_micros.load(Ordering::Relaxed) as f64) / 1_000_000.0;
            out.push_str(&format!(
                "proxpanel_http_request_duration_seconds_bucket{{method=\"{m}\",route=\"{r}\",le=\"+Inf\"}} {total}\n"
            ));
            out.push_str(&format!(
                "proxpanel_http_request_duration_seconds_sum{{method=\"{m}\",route=\"{r}\"}} {sum_secs:.6}\n"
            ));
            out.push_str(&format!(
                "proxpanel_http_request_duration_seconds_count{{method=\"{m}\",route=\"{r}\"}} {total}\n"
            ));
        }

        out.push_str("# HELP proxpanel_node_status Node status (1=online, 0=offline)\n");
        out.push_str("# TYPE proxpanel_node_status gauge\n");
        for item in self.node_status.iter() {
            let (nid, nname) = item.key();
            let v = *item.value();
            out.push_str(&format!(
                "proxpanel_node_status{{node_id=\"{}\",node_name=\"{}\"}} {}\n",
                esc_label(nid),
                esc_label(nname),
                v
            ));
        }

        out.push_str("# HELP proxpanel_node_cpu_usage Node CPU usage percentage\n");
        out.push_str("# TYPE proxpanel_node_cpu_usage gauge\n");
        for item in self.node_cpu.iter() {
            out.push_str(&format!(
                "proxpanel_node_cpu_usage{{node_id=\"{}\"}} {:.2}\n",
                esc_label(item.key()),
                *item.value()
            ));
        }

        out.push_str("# HELP proxpanel_node_memory_usage Node memory usage percentage\n");
        out.push_str("# TYPE proxpanel_node_memory_usage gauge\n");
        for item in self.node_mem.iter() {
            out.push_str(&format!(
                "proxpanel_node_memory_usage{{node_id=\"{}\"}} {:.2}\n",
                esc_label(item.key()),
                *item.value()
            ));
        }

        let default_snap = MetricsDbSnapshot::default();
        let s = snap.unwrap_or(&default_snap);

        out.push_str("# HELP proxpanel_active_connections Active proxy connections\n");
        out.push_str("# TYPE proxpanel_active_connections gauge\n");
        out.push_str(&format!(
            "proxpanel_active_connections {}\n",
            s.active_connections.max(0)
        ));

        out.push_str("# HELP proxpanel_traffic_bytes_total Total traffic in bytes\n");
        out.push_str("# TYPE proxpanel_traffic_bytes_total counter\n");
        out.push_str(&format!(
            "proxpanel_traffic_bytes_total{{direction=\"upload\"}} {}\n",
            s.traffic_upload_bytes.max(0)
        ));
        out.push_str(&format!(
            "proxpanel_traffic_bytes_total{{direction=\"download\"}} {}\n",
            s.traffic_download_bytes.max(0)
        ));

        out.push_str("# HELP proxpanel_clients_total Total active clients\n");
        out.push_str("# TYPE proxpanel_clients_total gauge\n");
        out.push_str(&format!(
            "proxpanel_clients_total {}\n",
            s.clients_total.max(0)
        ));

        out.push_str("# HELP proxpanel_subscriptions_active Active subscriptions\n");
        out.push_str("# TYPE proxpanel_subscriptions_active gauge\n");
        out.push_str(&format!(
            "proxpanel_subscriptions_active {}\n",
            s.subscriptions_active.max(0)
        ));

        out.push_str("# HELP proxpanel_revenue_total Total revenue\n");
        out.push_str("# TYPE proxpanel_revenue_total counter\n");
        out.push_str(&format!(
            "proxpanel_revenue_total {:.2}\n",
            s.revenue_total.max(0.0)
        ));

        if !s.node_info.is_empty() {
            out.push_str("# HELP proxpanel_node_basic_info Node metadata info metric\n");
            out.push_str("# TYPE proxpanel_node_basic_info gauge\n");
            for (nid, nname, country) in &s.node_info {
                out.push_str(&format!(
                    "proxpanel_node_basic_info{{node_id=\"{}\",node_name=\"{}\",country=\"{}\"}} 1\n",
                    esc_label(nid),
                    esc_label(nname),
                    esc_label(country)
                ));
            }
        }

        if !s.node_net_bps.is_empty() {
            out.push_str("# HELP proxpanel_node_network_rx_bytes_per_sec Node inbound bandwidth bytes/sec\n");
            out.push_str("# TYPE proxpanel_node_network_rx_bytes_per_sec gauge\n");
            for (nid, rx, _) in &s.node_net_bps {
                out.push_str(&format!(
                    "proxpanel_node_network_rx_bytes_per_sec{{node_id=\"{}\"}} {:.2}\n",
                    esc_label(nid),
                    rx.max(0.0)
                ));
            }

            out.push_str("# HELP proxpanel_node_network_tx_bytes_per_sec Node outbound bandwidth bytes/sec\n");
            out.push_str("# TYPE proxpanel_node_network_tx_bytes_per_sec gauge\n");
            for (nid, _, tx) in &s.node_net_bps {
                out.push_str(&format!(
                    "proxpanel_node_network_tx_bytes_per_sec{{node_id=\"{}\"}} {:.2}\n",
                    esc_label(nid),
                    tx.max(0.0)
                ));
            }
        }
        out
    }
}

fn esc_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_prometheus_metric_samples() {
        let reg = MetricsRegistry::new();
        reg.observe_http("GET", "/api/v1/clients", 200, 0.025);
        reg.set_node_status("n1", "EU-1", true);
        reg.set_node_telemetry("n1", 12.5, 44.0);

        let snap = MetricsDbSnapshot {
            active_connections: 19,
            traffic_upload_bytes: 1024,
            traffic_download_bytes: 4096,
            clients_total: 10,
            subscriptions_active: 8,
            revenue_total: 120.5,
            node_info: vec![("n1".into(), "EU-1".into(), "DE".into())],
            node_net_bps: vec![("n1".into(), 5000.0, 12000.0)],
        };

        let body = reg.render(42.0, Some(&snap));
        assert!(body.contains("proxpanel_active_connections 19\n"));
        assert!(body.contains("proxpanel_traffic_bytes_total{direction=\"upload\"} 1024\n"));
        assert!(body.contains("proxpanel_traffic_bytes_total{direction=\"download\"} 4096\n"));
        assert!(body.contains("proxpanel_clients_total 10\n"));
        assert!(body.contains("proxpanel_subscriptions_active 8\n"));
        assert!(body.contains("proxpanel_revenue_total 120.50\n"));
        assert!(body.contains("proxpanel_node_basic_info{node_id=\"n1\",node_name=\"EU-1\",country=\"DE\"} 1\n"));
        assert!(body.contains("proxpanel_node_network_rx_bytes_per_sec{node_id=\"n1\"} 5000.00\n"));
        assert!(body.contains("proxpanel_node_network_tx_bytes_per_sec{node_id=\"n1\"} 12000.00\n"));
    }
}
