use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{BG_PING_URL, BG_TEST_CONCURRENCY, ID_SEQ};

pub(crate) fn default_true() -> bool {
    true
}

fn sanitize_range_str(raw: &str, fallback: &str) -> String {
    let clean = raw.trim();
    if let Some((a, b)) = clean.split_once('-') {
        if let (Ok(x), Ok(y)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
            if x >= 1 && y >= x && y <= 1000 {
                return format!("{x}-{y}");
            }
        }
    } else if let Ok(v) = clean.parse::<u16>() {
        if (1..=1000).contains(&v) {
            return v.to_string();
        }
    }
    fallback.to_string()
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct AppSettings {
    pub theme: String,                  // "light" | "dark"
    pub connection_mode: String,        // "vpn_tun" | "local_proxy"
    #[serde(default = "String::new")]
    pub routing_mode: String,           // "bypass_iran" | "bypass_lan" | "global"
    pub bypass_iran: bool,              // kept synced with routing_mode == "bypass_iran"
    pub block_ads: bool,                // block ads via geosite:category-ads-all
    #[serde(default = "default_true")]
    pub block_quic: bool,               // block UDP 443 (QUIC) for faster YouTube
    pub allow_lan: bool,                // listen on 0.0.0.0
    pub enable_ipv6: bool,              // IPv6 DNS/routing & TUN IPv6 capture
    pub sniffing_enabled: bool,         // traffic sniffing (http/tls/quic)
    pub domain_strategy: String,        // "AsIs" | "IPIfNonMatch" | "IPOnDemand"
    pub mux_enabled: bool,              // Xray Mux multiplexing
    pub mux_concurrency: u16,           // 1..=64
    pub fragment_enabled: bool,         // TLS fragment
    pub fragment_length: String,        // default "10-20"
    pub fragment_interval: String,      // default "10-20"
    pub remote_dns: String,             // default "1.1.1.1"
    pub direct_dns: String,             // "auto" or IP e.g. "8.8.8.8"
    pub tun_mtu: u16,                   // 1280..=9000 (default 1500)
    pub socks_port: u16,                // default 10828
    pub http_port: u16,                 // default 10829
    pub test_url: String,               // default BG_PING_URL
    pub test_concurrency: usize,        // 1..=25 (default 8 on Android)
    pub geo_source: String,             // "iran" | "loyalsoldier"
    pub auto_start: bool,               // preserved for backup compatibility
    pub auto_connect: bool,             // auto-connect on launch
    pub last_server_id: Option<String>, // remembers last selected server
    #[serde(default)]
    pub split_tunnel_mode: String,      // "off" | "bypass" | "only"
    #[serde(default)]
    pub split_tunnel_apps: Vec<String>, // Android package names e.g. ["ir.mci.ecareapp", "com.whatsapp"]
    #[serde(default)]
    pub custom_direct_domains: Vec<String>,
    #[serde(default)]
    pub custom_proxy_domains: Vec<String>,
    #[serde(default)]
    pub kill_switch: bool,              // alert on unexpected VPN drop
    #[serde(default)]
    pub sub_auto_update_hours: u32,     // 0 = off, 6, 12, 24
    #[serde(default = "default_true")]
    pub hotkey_enabled: bool,           // preserved for backup compatibility
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "light".to_string(),
            connection_mode: "vpn_tun".to_string(),
            routing_mode: "bypass_iran".to_string(),
            bypass_iran: true,
            block_ads: false,
            block_quic: true,
            allow_lan: false,
            enable_ipv6: false,
            sniffing_enabled: true,
            domain_strategy: "AsIs".to_string(),
            mux_enabled: false,
            mux_concurrency: 8,
            fragment_enabled: false,
            fragment_length: "10-20".to_string(),
            fragment_interval: "10-20".to_string(),
            remote_dns: "1.1.1.1".to_string(),
            direct_dns: "auto".to_string(),
            tun_mtu: 1500,
            socks_port: 10828,
            http_port: 10829,
            test_url: BG_PING_URL.to_string(),
            test_concurrency: BG_TEST_CONCURRENCY,
            geo_source: "iran".to_string(),
            auto_start: false,
            auto_connect: false,
            last_server_id: None,
            split_tunnel_mode: "off".to_string(),
            split_tunnel_apps: Vec::new(),
            custom_direct_domains: Vec::new(),
            custom_proxy_domains: Vec::new(),
            kill_switch: false,
            sub_auto_update_hours: 0,
            hotkey_enabled: true,
        }
    }
}

impl AppSettings {
    pub fn sanitize(&mut self) {
        if self.theme != "dark" && self.theme != "light" {
            self.theme = "light".to_string();
        }
        self.connection_mode = match self.connection_mode.as_str() {
            "local_proxy" | "system_proxy" => "local_proxy".to_string(),
            _ => "vpn_tun".to_string(),
        };
        if !matches!(
            self.routing_mode.as_str(),
            "bypass_iran" | "bypass_lan" | "global"
        ) {
            self.routing_mode = if self.bypass_iran {
                "bypass_iran".to_string()
            } else {
                "global".to_string()
            };
        }
        self.bypass_iran = self.routing_mode == "bypass_iran";

        if !matches!(
            self.domain_strategy.as_str(),
            "AsIs" | "IPIfNonMatch" | "IPOnDemand"
        ) {
            self.domain_strategy = "AsIs".to_string();
        }
        self.mux_concurrency = self.mux_concurrency.clamp(1, 64);
        self.fragment_length = sanitize_range_str(&self.fragment_length, "10-20");
        self.fragment_interval = sanitize_range_str(&self.fragment_interval, "10-20");

        let rdns = self.remote_dns.trim();
        if rdns.is_empty()
            || (!rdns.starts_with("https://")
                && !rdns.starts_with("tcp://")
                && rdns.parse::<IpAddr>().is_err())
        {
            self.remote_dns = "1.1.1.1".to_string();
        } else {
            self.remote_dns = rdns.to_string();
        }

        let ddns = self.direct_dns.trim();
        if ddns.is_empty() || ddns.eq_ignore_ascii_case("auto") {
            self.direct_dns = "auto".to_string();
        } else if ddns.parse::<IpAddr>().is_ok() {
            self.direct_dns = ddns.to_string();
        } else {
            self.direct_dns = "auto".to_string();
        }

        self.tun_mtu = self.tun_mtu.clamp(1280, 9000);

        if self.socks_port < 1024 {
            self.socks_port = 10828;
        }
        if self.http_port < 1024 || self.http_port == self.socks_port {
            self.http_port = if self.socks_port == u16::MAX {
                self.socks_port - 1
            } else {
                self.socks_port + 1
            };
        }

        let turl = self.test_url.trim();
        if !turl.starts_with("http://") && !turl.starts_with("https://") {
            self.test_url = BG_PING_URL.to_string();
        } else {
            self.test_url = turl.to_string();
        }
        self.test_concurrency = self.test_concurrency.clamp(1, 25);

        if self.geo_source != "iran" && self.geo_source != "loyalsoldier" {
            self.geo_source = "iran".to_string();
        }
        if !matches!(self.split_tunnel_mode.as_str(), "off" | "bypass" | "only") {
            self.split_tunnel_mode = "off".to_string();
        }
        self.split_tunnel_apps = self
            .split_tunnel_apps
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.custom_direct_domains = self
            .custom_direct_domains
            .iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self.custom_proxy_domains = self
            .custom_proxy_domains
            .iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !matches!(self.sub_auto_update_hours, 0 | 6 | 12 | 24) {
            self.sub_auto_update_hours = 0;
        }
    }
}

#[derive(Serialize, Clone, Default)]
pub struct CoreAssetInfo {
    pub xray_version: String,
    pub tun_version: String,
    pub singbox_version: String,
    pub geoip_exists: bool,
    pub geoip_size: u64,
    pub geoip_updated: Option<u64>,
    pub geosite_exists: bool,
    pub geosite_size: u64,
    pub geosite_updated: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq, Eq)]
pub struct SubUsage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub use_proxy: bool,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub last_updated: u64,
    #[serde(default)]
    pub usage: Option<SubUsage>,
    #[serde(default)]
    pub server_count: usize,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ServerItem {
    pub id: String,
    pub uri: String,
    pub name: String,
    pub protocol: String,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub ping_ms: Option<u64>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub gemini: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub tested_at: Option<u64>,
    #[serde(default)]
    pub note: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct AppData {
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub servers: Vec<ServerItem>,
    #[serde(default)]
    pub settings: AppSettings,
}

#[derive(Serialize, Clone)]
pub struct VpnStatus {
    pub connected: bool,
    pub mode: String, // "vpn_tun" | "local_proxy"
    pub server_id: Option<String>,
    pub server_name: Option<String>,
    pub country: Option<String>,
    pub protocol: Option<String>,
    pub ping_ms: Option<u64>,
    pub socks_port: u16,
    pub http_port: u16,
    pub connected_at: Option<u64>,
    pub tunnel_active: bool,
    pub kill_switch_tripped: bool,
}

impl VpnStatus {
    pub fn disconnected(mode: &str, socks_port: u16, http_port: u16) -> Self {
        Self {
            connected: false,
            mode: mode.to_string(),
            server_id: None,
            server_name: None,
            country: None,
            protocol: None,
            ping_ms: None,
            socks_port,
            http_port,
            connected_at: None,
            tunnel_active: false,
            kill_switch_tripped: false,
        }
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn gen_id(prefix: &str) -> String {
    let n = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}_{}_{}", prefix, now_secs(), n)
}

pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 24];
    if getrandom::getrandom(&mut bytes).is_err() {
        let mut seed = now_secs() ^ 0x9e37_79b9_7f4a_7c15;
        for b in &mut bytes {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (seed >> 56) as u8;
        }
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn fnv1a_hex(s: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

pub fn load_data(path: &Path) -> AppData {
    let mut data: AppData = match std::fs::read_to_string(path) {
        Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
        Err(_) => AppData::default(),
    };
    data.settings.sanitize();
    data
}

pub async fn save_data(path: &Path, data: &AppData) {
    let Ok(serialized) = serde_json::to_string_pretty(data) else {
        return;
    };
    let tmp_path = path.with_extension(format!(
        "json.tmp.{}",
        ID_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if tokio::fs::write(&tmp_path, &serialized).await.is_ok()
        && tokio::fs::rename(&tmp_path, path).await.is_err()
    {
        let _ = tokio::fs::write(path, &serialized).await;
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }
}

pub fn recount_subscriptions(data: &mut AppData) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for s in &data.servers {
        if let Some(sid) = &s.source_id {
            *counts.entry(sid.clone()).or_insert(0) += 1;
        }
    }
    for sub in data.subscriptions.iter_mut() {
        sub.server_count = counts.get(&sub.id).copied().unwrap_or(0);
    }
}
