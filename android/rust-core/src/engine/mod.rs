pub mod config;
pub mod network;
pub mod parser;
pub mod singbox;
pub mod tester;
pub mod updater;

pub use config::*;
pub use parser::{extract_uris_from_payload, fetch_subscription, merge_sub_servers, parse_uri};
pub use tester::{check_active_services, ping_active_vpn, run_active_speedtest, run_server_test};
pub use updater::{get_core_asset_info, update_geo_files};

use network::*;
use parser::*;
use serde_json::{json, Value};
use singbox::build_singbox_config;
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tester::{adapt_outbound_for_xray, wait_for_port_or_exit};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const TUN_NAME: &str = "tun0";

const BG_PING_URL: &str = "http://www.gstatic.com/generate_204";
const BG_DNS_SERVERS: &[&str] = &["1.1.1.1", "8.8.8.8"];
const BG_TEST_TIMEOUT_SEC: u64 = 6;
pub const BG_TEST_CONCURRENCY: usize = 8;

static NEXT_PORT: AtomicU16 = AtomicU16::new(22000);
static ID_SEQ: AtomicU64 = AtomicU64::new(1);
static RESERVED_PORTS: OnceLock<std::sync::Mutex<HashSet<u16>>> = OnceLock::new();
static CACHED_VERSIONS: OnceLock<std::sync::Mutex<Option<(String, String)>>> = OnceLock::new();

pub struct TrafficCounters {
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub last_sample: std::sync::Mutex<(Instant, u64, u64)>,
    pub rx_bps: AtomicU64,
    pub tx_bps: AtomicU64,
}

impl TrafficCounters {
    pub fn new() -> Self {
        Self {
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            last_sample: std::sync::Mutex::new((Instant::now(), 0, 0)),
            rx_bps: AtomicU64::new(0),
            tx_bps: AtomicU64::new(0),
        }
    }

    pub fn update_totals(&self, rx_total: u64, tx_total: u64) {
        self.rx_bytes.store(rx_total, Ordering::Relaxed);
        self.tx_bytes.store(tx_total, Ordering::Relaxed);
    }

    pub fn reset(&self) {
        self.rx_bytes.store(0, Ordering::Relaxed);
        self.tx_bytes.store(0, Ordering::Relaxed);
        self.rx_bps.store(0, Ordering::Relaxed);
        self.tx_bps.store(0, Ordering::Relaxed);
        if let Ok(mut guard) = self.last_sample.lock() {
            *guard = (Instant::now(), 0, 0);
        }
    }

    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        let now = Instant::now();
        let total_rx = self.rx_bytes.load(Ordering::Relaxed);
        let total_tx = self.tx_bytes.load(Ordering::Relaxed);

        if let Ok(mut last) = self.last_sample.lock() {
            let elapsed = now.duration_since(last.0).as_secs_f64();
            if elapsed >= 0.45 {
                let rx_speed = ((total_rx.saturating_sub(last.1)) as f64 / elapsed) as u64;
                let tx_speed = ((total_tx.saturating_sub(last.2)) as f64 / elapsed) as u64;
                self.rx_bps.store(rx_speed, Ordering::Relaxed);
                self.tx_bps.store(tx_speed, Ordering::Relaxed);
                *last = (now, total_rx, total_tx);
            }
        }

        (
            self.rx_bps.load(Ordering::Relaxed),
            self.tx_bps.load(Ordering::Relaxed),
            total_rx,
            total_tx,
        )
    }
}

pub struct CleanupState {
    pub active_core_pid: AtomicU32,
    pub core_cfg_path: std::sync::Mutex<Option<PathBuf>>,
}

impl CleanupState {
    pub fn new() -> Self {
        Self {
            active_core_pid: AtomicU32::new(0),
            core_cfg_path: std::sync::Mutex::new(None),
        }
    }

    pub fn attach_child_pid(&self, _pid: u32) {}

    pub fn force_cleanup_sync(&self) {
        let core_pid = self.active_core_pid.swap(0, Ordering::SeqCst);
        if core_pid != 0 {
            kill_pid_sync(core_pid);
        }
        if let Some(p) = self
            .core_cfg_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Clone, serde::Serialize)]
pub struct VpnStartParams {
    pub socks_port: u16,
    pub http_port: u16,
    pub mtu: u16,
    pub enable_ipv6: bool,
    pub remote_dns: String,
    pub split_mode: String,
    pub split_apps: Vec<String>,
    pub server_name: String,
}

pub trait PlatformVpnHooks: Send + Sync {
    fn start_android_vpn(&self, params: &VpnStartParams);
    fn stop_android_vpn(&self);
    fn on_theme_changed(&self, dark: bool);
}

pub struct NoopPlatformHooks;

impl PlatformVpnHooks for NoopPlatformHooks {
    fn start_android_vpn(&self, _params: &VpnStartParams) {}
    fn stop_android_vpn(&self) {}
    fn on_theme_changed(&self, _dark: bool) {}
}

pub struct VpnManager {
    pub core_child: Option<Child>,
    pub status: VpnStatus,
    pub cfg_path: Option<PathBuf>,
    pub pending_vpn_params: Option<VpnStartParams>,
    pub physical_iface: Option<String>,
    pub physical_gateway: Option<String>,
}

impl VpnManager {
    pub fn new(mode: &str, socks_port: u16, http_port: u16) -> Self {
        Self {
            core_child: None,
            status: VpnStatus::disconnected(mode, socks_port, http_port),
            cfg_path: None,
            pending_vpn_params: None,
            physical_iface: None,
            physical_gateway: None,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<AppData>>,
    pub vpn: Arc<Mutex<VpnManager>>,
    pub op_lock: Arc<Mutex<()>>,
    pub cleanup: Arc<CleanupState>,
    pub traffic: Arc<TrafficCounters>,
    pub data_path: PathBuf,
    pub cache_dir: PathBuf,
    pub asset_dir: PathBuf,
    pub core_path: PathBuf,
    pub singbox_path: Option<PathBuf>,
    pub logs: Arc<std::sync::Mutex<VecDeque<String>>>,
    pub hooks: Arc<dyn PlatformVpnHooks>,
}

impl AppState {
    pub fn push_log(&self, msg: impl AsRef<str>) {
        let secs = now_secs() % 86400;
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        let line = format!("[{h:02}:{m:02}:{s:02}] {}", msg.as_ref());
        let mut guard = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 300 {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    pub fn snapshot_logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn clear_logs(&self) {
        self.logs.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

async fn warmup_core_proxy(socks_port: u16) {
    let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}")) else {
        return;
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(1800))
        .build()
    else {
        return;
    };
    if let Ok(resp) = client.get(BG_PING_URL).send().await {
        let _ = resp.bytes().await;
    }
}

async fn disconnect_vpn_locked(state: &AppState) -> VpnStatus {
    let (mode, socks_port, http_port) = {
        let s = &state.store.lock().await.settings;
        (s.connection_mode.clone(), s.socks_port, s.http_port)
    };

    state.hooks.stop_android_vpn();

    let (core_child, cfg_path) = {
        let mut mgr = state.vpn.lock().await;
        mgr.pending_vpn_params = None;
        (mgr.core_child.take(), mgr.cfg_path.take())
    };

    if let Some(mut core) = core_child {
        let _ = core.kill().await;
        let _ = core.wait().await;
    }
    state.cleanup.active_core_pid.store(0, Ordering::SeqCst);

    if let Some(path) = cfg_path {
        let _ = tokio::fs::remove_file(path).await;
    }
    *state
        .cleanup
        .core_cfg_path
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;

    state.traffic.reset();
    let mut mgr = state.vpn.lock().await;
    mgr.status = VpnStatus::disconnected(&mode, socks_port, http_port);
    mgr.status.clone()
}

pub async fn disconnect_vpn_inner(state: &AppState) -> VpnStatus {
    let _op_guard = state.op_lock.lock().await;
    state.push_log("Disconnected VPN.");
    disconnect_vpn_locked(state).await
}

pub async fn check_alive_and_recover(state: &AppState) -> VpnStatus {
    let (mode, socks_port, http_port, kill_switch_on) = {
        let s = &state.store.lock().await.settings;
        (s.connection_mode.clone(), s.socks_port, s.http_port, s.kill_switch)
    };

    let (crashed, was_tun) = {
        let mut mgr = state.vpn.lock().await;
        let mut dead = false;
        if let Some(core) = mgr.core_child.as_mut() {
            if matches!(core.try_wait(), Ok(Some(_))) {
                dead = true;
            }
        }
        if !dead {
            return mgr.status.clone();
        }
        let was_tun = mgr.status.tunnel_active;
        mgr.core_child = None;
        mgr.cfg_path = None;
        mgr.pending_vpn_params = None;
        let mut st = VpnStatus::disconnected(&mode, socks_port, http_port);
        if kill_switch_on && was_tun {
            st.kill_switch_tripped = true;
        }
        mgr.status = st;
        (true, was_tun)
    };

    if crashed {
        state.hooks.stop_android_vpn();
        state.push_log("VPN core process exited unexpectedly.");
        if kill_switch_on && was_tun {
            state.push_log("Kill Switch triggered after unexpected VPN drop.");
        }
        state.cleanup.force_cleanup_sync();
        state.traffic.reset();
    }

    state.vpn.lock().await.status.clone()
}

pub async fn connect_vpn_inner(
    state: &AppState,
    server: &ServerItem,
    mode_override: Option<&str>,
) -> Result<VpnStatus, String> {
    let _op_guard = state.op_lock.lock().await;

    let settings = { state.store.lock().await.settings.clone() };
    let mode = match mode_override {
        Some("local_proxy") | Some("system_proxy") => "local_proxy".to_string(),
        Some(_) => "vpn_tun".to_string(),
        None => {
            if settings.connection_mode == "local_proxy"
                || settings.connection_mode == "system_proxy"
            {
                "local_proxy".to_string()
            } else {
                "vpn_tun".to_string()
            }
        }
    };
    let is_vpn_tun = mode == "vpn_tun";

    let (proto, _, mut outbound) = parse_uri(&server.uri)
        .ok_or_else(|| "This server link is invalid or unsupported.".to_string())?;
    let use_singbox = is_singbox_only_protocol(proto) || !state.core_path.exists();

    if use_singbox && state.singbox_path.is_none() {
        return Err("sing-box core binary (libsingbox.so) was not found.".to_string());
    }
    if !use_singbox && !state.core_path.exists() {
        return Err("Xray core binary (libxray.so) was not found.".to_string());
    }

    state.push_log(format!(
        "Connecting to {} ({proto}) via {} ({})...",
        server.name,
        if is_vpn_tun { "Android VPN" } else { "Local Proxy" },
        if use_singbox { "sing-box" } else { "Xray" }
    ));

    let _ = disconnect_vpn_locked(state).await;
    let _ = tokio::fs::create_dir_all(&state.cache_dir).await;

    let socks_port = settings.socks_port;
    let http_port = settings.http_port;

    let cfg_path = state.cache_dir.join(format!("{}.json", gen_id("pd_core")));
    let err_path = state.cache_dir.join(format!("{}.log", gen_id("pd_core_err")));

    let mut core_child = if use_singbox {
        let sb_bin = state
            .singbox_path
            .as_ref()
            .ok_or_else(|| "libsingbox.so is missing.".to_string())?;
        // Android VpnService + hev-socks5-tunnel handles the TUN device; sing-box serves mixed SOCKS5+HTTP.
        let (sb_cfg, _) =
            build_singbox_config(&server.uri, &settings, socks_port, None, false)?;
        tokio::fs::write(&cfg_path, sb_cfg.to_string())
            .await
            .map_err(|e| format!("Failed to write sing-box config: {e}"))?;

        let stderr_file = std::fs::File::create(&err_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(sb_bin);
        cmd.args(["run", "-c", cfg_path.to_str().unwrap_or("")])
            .current_dir(&state.asset_dir)
            .stdout(Stdio::null())
            .stderr(stderr_file)
            .kill_on_drop(true);

        cmd.spawn().map_err(|e| {
            let _ = std::fs::remove_file(&cfg_path);
            let _ = std::fs::remove_file(&err_path);
            format!("Failed to start sing-box engine: {e}")
        })?
    } else {
        let server_host = extract_host_port(&outbound)
            .map(|(h, _)| h)
            .unwrap_or_default();
        outbound["tag"] = json!("proxy");
        adapt_outbound_for_xray(&mut outbound, &state.core_path, &state.asset_dir);
        apply_mux_if_enabled(&mut outbound, settings.mux_enabled, settings.mux_concurrency);
        let needs_fragment = apply_fragment_if_enabled(&mut outbound, settings.fragment_enabled);

        let direct_outbound = json!({ "tag": "direct", "protocol": "freedom" });
        let mut outbounds = vec![
            outbound,
            direct_outbound,
            json!({ "tag": "block", "protocol": "blackhole" }),
            json!({ "tag": "dns-out", "protocol": "dns" }),
        ];
        if needs_fragment {
            outbounds.push(build_fragment_outbound(
                None,
                &settings.fragment_length,
                &settings.fragment_interval,
            ));
        }

        let asset_dir_scan = state.asset_dir.clone();
        let (geoip_tags, geosite_tags) = tokio::task::spawn_blocking(move || {
            (
                read_geo_dat_tags(&asset_dir_scan.join("geoip.dat")),
                read_geo_dat_tags(&asset_dir_scan.join("geosite.dat")),
            )
        })
        .await
        .unwrap_or_default();

        let primary_remote_dns = if settings.remote_dns.starts_with("https://")
            || settings.remote_dns.starts_with("tcp://")
        {
            settings.remote_dns.clone()
        } else if settings.remote_dns.parse::<IpAddr>().is_ok() {
            format!("tcp://{}", settings.remote_dns)
        } else {
            "tcp://1.1.1.1".to_string()
        };

        let mut dns_servers: Vec<Value> = vec![json!(primary_remote_dns)];
        if primary_remote_dns != "tcp://8.8.8.8" {
            dns_servers.push(json!("tcp://8.8.8.8"));
        }

        let direct_dns_ip: Option<String> = if settings.direct_dns != "auto"
            && settings.direct_dns.parse::<IpAddr>().is_ok()
        {
            Some(settings.direct_dns.clone())
        } else {
            Some("8.8.8.8".to_string())
        };

        let mut direct_dns_domains: Vec<String> = Vec::new();
        if !server_host.is_empty() && server_host.parse::<IpAddr>().is_err() {
            direct_dns_domains.push(format!("full:{server_host}"));
        }
        if settings.routing_mode == "bypass_iran" {
            direct_dns_domains.extend([
                "regexp:.*\\.ir$".to_string(),
                "domain:digikala.com".to_string(),
                "domain:aparat.com".to_string(),
                "domain:divar.ir".to_string(),
                "domain:snapp.ir".to_string(),
                "domain:torob.com".to_string(),
                "domain:rubika.ir".to_string(),
                "domain:eitaa.com".to_string(),
                "domain:bale.ai".to_string(),
                "domain:shaparak.ir".to_string(),
            ]);
            if geosite_tags.contains("IR") {
                direct_dns_domains.push("geosite:ir".to_string());
            } else if geosite_tags.contains("CATEGORY-IR") {
                direct_dns_domains.push("geosite:category-ir".to_string());
            }
        }
        if let (Some(ref ddns), false) = (&direct_dns_ip, direct_dns_domains.is_empty()) {
            dns_servers.push(json!({
                "address": ddns,
                "domains": direct_dns_domains,
                "skipFallback": true
            }));
        }

        let query_strategy = if settings.enable_ipv6 {
            "UseIP"
        } else {
            "UseIPv4"
        };

        let listen_addr = if settings.allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };

        let inbounds = vec![
            json!({
                "tag": "socks-in",
                "port": socks_port,
                "listen": listen_addr,
                "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true },
                "sniffing": {
                    "enabled": settings.sniffing_enabled,
                    "destOverride": ["http", "tls", "quic"]
                }
            }),
            json!({
                "tag": "http-in",
                "port": http_port,
                "listen": listen_addr,
                "protocol": "http",
                "settings": { "allowTransparent": false },
                "sniffing": {
                    "enabled": settings.sniffing_enabled,
                    "destOverride": ["http", "tls", "quic"]
                }
            }),
        ];

        let cfg = json!({
            "log": { "loglevel": "error" },
            "dns": {
                "tag": "dns-internal",
                "queryStrategy": query_strategy,
                "servers": dns_servers
            },
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {
                "domainStrategy": settings.domain_strategy,
                "rules": build_routing_rules(
                    &settings,
                    &geoip_tags,
                    &geosite_tags,
                    direct_dns_ip.as_deref(),
                    false,
                )
            }
        });

        tokio::fs::write(&cfg_path, cfg.to_string())
            .await
            .map_err(|e| format!("Failed to write Xray config: {e}"))?;

        let stderr_file = std::fs::File::create(&err_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(&state.core_path);
        cmd.args(["run", "-c", cfg_path.to_str().unwrap_or("")])
            .env("XRAY_LOCATION_ASSET", &state.asset_dir)
            .stdout(Stdio::null())
            .stderr(stderr_file)
            .kill_on_drop(true);

        cmd.spawn().map_err(|e| {
            let _ = std::fs::remove_file(&cfg_path);
            let _ = std::fs::remove_file(&err_path);
            format!("Failed to start Xray engine: {e}")
        })?
    };

    if let Some(pid) = core_child.id() {
        state.cleanup.active_core_pid.store(pid, Ordering::SeqCst);
    }
    *state
        .cleanup
        .core_cfg_path
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(cfg_path.clone());

    if !wait_for_port_or_exit(&mut core_child, socks_port, 5000).await {
        let err_text = tokio::fs::read_to_string(&err_path)
            .await
            .unwrap_or_default();
        let _ = core_child.kill().await;
        let _ = core_child.wait().await;
        let _ = tokio::fs::remove_file(&cfg_path).await;
        let _ = tokio::fs::remove_file(&err_path).await;
        state.cleanup.active_core_pid.store(0, Ordering::SeqCst);
        let detail = err_text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("Core failed to open local SOCKS5 port.");
        state.push_log(format!("Core start failed: {detail}"));
        return Err(format!("Core startup failed: {detail}"));
    }
    let _ = tokio::fs::remove_file(&err_path).await;

    let vpn_params = VpnStartParams {
        socks_port,
        http_port: if use_singbox { socks_port } else { http_port },
        mtu: settings.tun_mtu,
        enable_ipv6: settings.enable_ipv6,
        remote_dns: settings.remote_dns.clone(),
        split_mode: settings.split_tunnel_mode.clone(),
        split_apps: settings.split_tunnel_apps.clone(),
        server_name: server.name.clone(),
    };

    let status = VpnStatus {
        connected: true,
        mode: mode.clone(),
        server_id: Some(server.id.clone()),
        server_name: Some(server.name.clone()),
        country: server.country.clone(),
        protocol: Some(proto.to_string()),
        ping_ms: server.ping_ms,
        socks_port,
        http_port: if use_singbox { socks_port } else { http_port },
        connected_at: Some(now_secs()),
        tunnel_active: is_vpn_tun,
        kill_switch_tripped: false,
    };

    state.traffic.reset();
    {
        let mut mgr = state.vpn.lock().await;
        mgr.core_child = Some(core_child);
        mgr.cfg_path = Some(cfg_path);
        mgr.status = status.clone();
        mgr.pending_vpn_params = if is_vpn_tun {
            Some(vpn_params.clone())
        } else {
            None
        };
    }

    // Android VpnService is started directly from the WebView UI thread via AndroidBridge.startVpn()
    // so VpnService.prepare() consent dialog and error feedback always work reliably.

    tokio::spawn(warmup_core_proxy(socks_port));
    state.push_log(format!("Connected to {} ({proto}).", server.name));

    Ok(status)
}
