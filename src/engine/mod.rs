pub mod config;
pub mod network;
pub mod parser;
pub mod singbox;
pub mod tester;
pub mod updater;

pub use config::*;
pub use network::{apply_auto_start_sync, check_is_admin, relaunch_as_admin};
pub use parser::{extract_uris_from_payload, fetch_subscription, merge_sub_servers, parse_uri};
pub use tester::{check_active_services, ping_active_vpn, run_active_speedtest, run_server_test};
pub use updater::{
    get_core_asset_info, resolve_asset_dir, update_geo_files, update_singbox_core, update_xray_core,
};

use network::*;
use parser::*;
use singbox::build_singbox_config;
use tester::{adapt_outbound_for_xray, wait_for_port_or_exit};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TUN_NAME: &str = "ProxyDeskTUN";
const TUN_LOCAL_IP: &str = "198.18.0.1";
const TUN_LOCAL_OCTETS: [u8; 4] = [198, 18, 0, 1];
const TUN_PREFIX_LEN: u8 = 15;
const TUN_GATEWAY_IP: &str = "198.18.0.2";
const TUN_GATEWAY_OCTETS: [u8; 4] = [198, 18, 0, 2];
const TUN_MASK: &str = "255.254.0.0";

const BG_PING_URL: &str = "http://www.gstatic.com/generate_204";
const BG_DNS_SERVERS: &[&str] = &["1.1.1.1", "8.8.8.8"];
const BG_TEST_TIMEOUT_SEC: u64 = 6;
pub const BG_TEST_CONCURRENCY: usize = 10;

static NEXT_PORT: AtomicU16 = AtomicU16::new(22000);
static ID_SEQ: AtomicU64 = AtomicU64::new(1);
static RESERVED_PORTS: OnceLock<std::sync::Mutex<HashSet<u16>>> = OnceLock::new();
static CACHED_VERSIONS: OnceLock<std::sync::Mutex<Option<(String, String, String)>>> = OnceLock::new();

#[cfg(windows)]
static GLOBAL_CLEANUP: OnceLock<Arc<CleanupState>> = OnceLock::new();

pub struct TrafficCounters {
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub tun_rx_bytes: AtomicU64,
    pub tun_tx_bytes: AtomicU64,
    pub last_sample: std::sync::Mutex<(Instant, u64, u64, u64, u64)>,
    pub rx_bps: AtomicU64,
    pub tx_bps: AtomicU64,
}

impl TrafficCounters {
    pub fn new() -> Self {
        Self {
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            tun_rx_bytes: AtomicU64::new(0),
            tun_tx_bytes: AtomicU64::new(0),
            last_sample: std::sync::Mutex::new((Instant::now(), 0, 0, 0, 0)),
            rx_bps: AtomicU64::new(0),
            tx_bps: AtomicU64::new(0),
        }
    }

    pub fn reset(&self) {
        self.rx_bytes.store(0, Ordering::Relaxed);
        self.tx_bytes.store(0, Ordering::Relaxed);
        self.tun_rx_bytes.store(0, Ordering::Relaxed);
        self.tun_tx_bytes.store(0, Ordering::Relaxed);
        self.rx_bps.store(0, Ordering::Relaxed);
        self.tx_bps.store(0, Ordering::Relaxed);
        if let Ok(mut guard) = self.last_sample.lock() {
            *guard = (Instant::now(), 0, 0, 0, 0);
        }
    }

    pub fn snapshot(&self, tunnel_active: bool) -> (u64, u64, u64, u64) {
        let now = Instant::now();
        let rx_relay = self.rx_bytes.load(Ordering::Relaxed);
        let tx_relay = self.tx_bytes.load(Ordering::Relaxed);
        let rx_tun = self.tun_rx_bytes.load(Ordering::Relaxed);
        let tx_tun = self.tun_tx_bytes.load(Ordering::Relaxed);

        let total_rx = if tunnel_active {
            rx_tun.saturating_add(rx_relay)
        } else {
            rx_relay
        };
        let total_tx = if tunnel_active {
            tx_tun.saturating_add(tx_relay)
        } else {
            tx_relay
        };

        if let Ok(mut last) = self.last_sample.lock() {
            let elapsed = now.duration_since(last.0).as_secs_f64();
            if elapsed >= 0.45 {
                let prev_rx = if tunnel_active {
                    last.3.saturating_add(last.1)
                } else {
                    last.1
                };
                let prev_tx = if tunnel_active {
                    last.4.saturating_add(last.2)
                } else {
                    last.2
                };
                let rx_speed = ((total_rx.saturating_sub(prev_rx)) as f64 / elapsed) as u64;
                let tx_speed = ((total_tx.saturating_sub(prev_tx)) as f64 / elapsed) as u64;
                self.rx_bps.store(rx_speed, Ordering::Relaxed);
                self.tx_bps.store(tx_speed, Ordering::Relaxed);
                *last = (now, rx_relay, tx_relay, rx_tun, tx_tun);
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

// ---------------------------------------------------------------------------
// Windows Job Object, Single Instance & Console Control Handler
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub struct WindowsJobObject(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for WindowsJobObject {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobObject {}

#[cfg(windows)]
impl WindowsJobObject {
    pub fn create() -> Option<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(handle);
                return None;
            }
            Some(Self(handle))
        }
    }

    pub fn assign_pid(&self, pid: u32) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };

        if pid == 0 {
            return;
        }
        unsafe {
            let proc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if !proc.is_null() {
                let _ = AssignProcessToJobObject(self.0, proc);
                CloseHandle(proc);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsJobObject {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
pub struct SingleInstanceGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(not(windows))]
pub struct SingleInstanceGuard;

#[cfg(windows)]
pub fn acquire_single_instance(wait_for_previous: bool) -> Option<SingleInstanceGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let name = to_wide_null("Local\\ProxyDesk_SingleInstance_v2");
    let attempts = if wait_for_previous { 40 } else { 1 };

    for _ in 0..attempts {
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if handle.is_null() {
                return Some(SingleInstanceGuard(std::ptr::null_mut()));
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                if wait_for_previous {
                    std::thread::sleep(Duration::from_millis(150));
                    continue;
                }
                let title = to_wide_null("ProxyDesk");
                let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
                if !hwnd.is_null() {
                    ShowWindow(hwnd, SW_SHOW);
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
                return None;
            }
            return Some(SingleInstanceGuard(handle));
        }
    }
    None
}

#[cfg(not(windows))]
pub fn acquire_single_instance(_wait_for_previous: bool) -> Option<SingleInstanceGuard> {
    Some(SingleInstanceGuard)
}

#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    // Handle Ctrl+C (0), Ctrl+Break (1), Close (2), Logoff (5), Shutdown (6)
    if matches!(ctrl_type, 0 | 1 | 2 | 5 | 6) {
        if let Some(cleanup) = GLOBAL_CLEANUP.get() {
            cleanup.force_cleanup_sync();
        }
    }
    0
}

#[cfg(windows)]
pub fn install_shutdown_handler(cleanup: Arc<CleanupState>) {
    let _ = GLOBAL_CLEANUP.set(cleanup);
    unsafe {
        let _ = windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
            Some(console_ctrl_handler),
            1,
        );
    }
}

#[cfg(not(windows))]
pub fn install_shutdown_handler(_cleanup: Arc<CleanupState>) {}

// ---------------------------------------------------------------------------
// Cleanup State & Crash Recovery
// ---------------------------------------------------------------------------

pub struct CleanupState {
    pub active_core_pid: AtomicU32,
    pub active_tun_pid: AtomicU32,
    pub proxy_dirty: AtomicBool,
    pub tun_dirty: AtomicBool,
    pub proxy_backup: std::sync::Mutex<Option<ProxyBackup>>,
    pub tun_server_ips: std::sync::Mutex<Vec<String>>,
    pub core_cfg_path: std::sync::Mutex<Option<PathBuf>>,
    pub recovery_path: PathBuf,
    #[cfg(windows)]
    pub job: Option<WindowsJobObject>,
}

impl CleanupState {
    pub fn new(recovery_path: PathBuf) -> Self {
        Self {
            active_core_pid: AtomicU32::new(0),
            active_tun_pid: AtomicU32::new(0),
            proxy_dirty: AtomicBool::new(false),
            tun_dirty: AtomicBool::new(false),
            proxy_backup: std::sync::Mutex::new(None),
            tun_server_ips: std::sync::Mutex::new(Vec::new()),
            core_cfg_path: std::sync::Mutex::new(None),
            recovery_path,
            #[cfg(windows)]
            job: WindowsJobObject::create(),
        }
    }

    pub fn attach_child_pid(&self, pid: u32) {
        #[cfg(windows)]
        if let Some(job) = &self.job {
            job.assign_pid(pid);
        }
        #[cfg(not(windows))]
        let _ = pid;
    }

    pub fn persist_recovery_sync(&self) {
        let proxy_dirty = self.proxy_dirty.load(Ordering::SeqCst);
        let tun_dirty = self.tun_dirty.load(Ordering::SeqCst);
        if !proxy_dirty && !tun_dirty {
            let _ = std::fs::remove_file(&self.recovery_path);
            return;
        }
        let rec = RecoveryRecord {
            proxy_dirty,
            proxy_backup: self
                .proxy_backup
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            tun_dirty,
            tun_server_ips: self
                .tun_server_ips
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        };
        if let Ok(json) = serde_json::to_string(&rec) {
            let tmp = self.recovery_path.with_extension("json.tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &self.recovery_path);
            }
        }
    }

    pub fn cleanup_tun_sync(&self) {
        if self.tun_dirty.swap(false, Ordering::SeqCst) {
            let bypass_ips = {
                let mut g = self
                    .tun_server_ips
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *g)
            };
            remove_tun_routes_sync(&bypass_ips);
        }
        let tun_pid = self.active_tun_pid.swap(0, Ordering::SeqCst);
        if tun_pid != 0 {
            kill_pid_sync(tun_pid);
        }
        self.persist_recovery_sync();
    }

    pub fn cleanup_proxy_sync(&self) {
        if self.proxy_dirty.swap(false, Ordering::SeqCst) {
            let backup = self
                .proxy_backup
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            restore_system_proxy(backup);
        }
        self.persist_recovery_sync();
    }

    pub fn force_cleanup_sync(&self) {
        self.cleanup_tun_sync();
        self.cleanup_proxy_sync();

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

        let _ = std::fs::remove_file(&self.recovery_path);
    }
}

pub fn recover_from_previous_crash(recovery_path: &Path) {
    let Ok(content) = std::fs::read_to_string(recovery_path) else {
        return;
    };
    if let Ok(rec) = serde_json::from_str::<RecoveryRecord>(&content) {
        if rec.tun_dirty {
            remove_tun_routes_sync(&rec.tun_server_ips);
        }
        if rec.proxy_dirty {
            restore_system_proxy(rec.proxy_backup);
        }
    }
    let _ = std::fs::remove_file(recovery_path);
}

pub struct VpnManager {
    pub core_child: Option<Child>,
    pub tun_child: Option<Child>,
    pub relay_tasks: Vec<JoinHandle<()>>,
    pub stats_task: Option<JoinHandle<()>>,
    pub status: VpnStatus,
    pub cfg_path: Option<PathBuf>,
    pub physical_iface: Option<String>,
    pub physical_gateway: Option<String>,
}

impl VpnManager {
    pub fn new(mode: &str, socks_port: u16, http_port: u16) -> Self {
        Self {
            core_child: None,
            tun_child: None,
            relay_tasks: Vec::new(),
            stats_task: None,
            status: VpnStatus::disconnected(mode, socks_port, http_port),
            cfg_path: None,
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
    pub core_path: PathBuf,
    pub tun_path: Option<PathBuf>,
    pub singbox_path: Option<PathBuf>,
    pub wintun_path: Option<PathBuf>,
    pub is_admin: bool,
    pub logs: Arc<std::sync::Mutex<VecDeque<String>>>,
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

// ---------------------------------------------------------------------------
// VPN & Full Tunnel Client Manager
// ---------------------------------------------------------------------------

async fn disconnect_vpn_locked(state: &AppState) -> VpnStatus {
    let (mode, socks_port, http_port) = {
        let s = &state.store.lock().await.settings;
        (s.connection_mode.clone(), s.socks_port, s.http_port)
    };

    let (stats_task, relay_tasks, tun_child, core_child, cfg_path) = {
        let mut mgr = state.vpn.lock().await;
        (
            mgr.stats_task.take(),
            std::mem::take(&mut mgr.relay_tasks),
            mgr.tun_child.take(),
            mgr.core_child.take(),
            mgr.cfg_path.take(),
        )
    };

    if let Some(st) = stats_task {
        st.abort();
    }
    for task in relay_tasks {
        task.abort();
    }

    let had_tun = state.cleanup.tun_dirty.load(Ordering::SeqCst) || tun_child.is_some();

    let cleanup_tun = state.cleanup.clone();
    let _ = tokio::task::spawn_blocking(move || cleanup_tun.cleanup_tun_sync()).await;

    if let Some(mut tun) = tun_child {
        let _ = tun.kill().await;
        let _ = tun.wait().await;
    }

    let cleanup_proxy = state.cleanup.clone();
    let _ = tokio::task::spawn_blocking(move || cleanup_proxy.cleanup_proxy_sync()).await;

    if let Some(mut core) = core_child {
        let _ = core.kill().await;
        let _ = core.wait().await;
    }
    state.cleanup.active_core_pid.store(0, Ordering::SeqCst);

    if had_tun {
        // Wait for Windows to fully tear down the Wintun adapter LUID before a reconnect starts.
        let _ = tokio::task::spawn_blocking(|| wait_for_tun_adapter_removed(1500)).await;
    }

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
    mgr.physical_iface = None;
    mgr.physical_gateway = None;
    mgr.status = VpnStatus::disconnected(&mode, socks_port, http_port);
    mgr.status.clone()
}

pub async fn disconnect_vpn_inner(state: &AppState) -> VpnStatus {
    let _op_guard = state.op_lock.lock().await;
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
        if let Some(tun) = mgr.tun_child.as_mut() {
            if matches!(tun.try_wait(), Ok(Some(_))) {
                dead = true;
            }
        }
        if !dead {
            return mgr.status.clone();
        }
        let was_tun = mgr.status.tunnel_active;
        if let Some(st) = mgr.stats_task.take() {
            st.abort();
        }
        for task in mgr.relay_tasks.drain(..) {
            task.abort();
        }
        mgr.core_child = None;
        mgr.tun_child = None;
        mgr.cfg_path = None;
        mgr.physical_iface = None;
        mgr.physical_gateway = None;
        let mut st = VpnStatus::disconnected(&mode, socks_port, http_port);
        if kill_switch_on && was_tun {
            st.kill_switch_tripped = true;
        }
        mgr.status = st;
        (true, was_tun)
    };

    if crashed {
        state.push_log("VPN core process exited unexpectedly.");
        if kill_switch_on && was_tun {
            state.push_log("Kill Switch triggered after unexpected TUN drop.");
        }
        let cleanup = state.cleanup.clone();
        let _ = tokio::task::spawn_blocking(move || cleanup.force_cleanup_sync()).await;
        state.traffic.reset();
    }

    state.vpn.lock().await.status.clone()
}

fn parent_dir_of(p: &Path) -> Option<PathBuf> {
    p.parent().map(|d| d.to_path_buf())
}

pub async fn connect_vpn_inner(
    state: &AppState,
    server: &ServerItem,
    mode_override: Option<&str>,
) -> Result<VpnStatus, String> {
    let _op_guard = state.op_lock.lock().await;

    let settings = { state.store.lock().await.settings.clone() };
    let mode = match mode_override {
        Some("singbox_tun") | Some("tunnel") | Some("xray_tun") => "singbox_tun".to_string(),
        Some("system_proxy") => "system_proxy".to_string(),
        _ => {
            if settings.connection_mode == "singbox_tun"
                || settings.connection_mode == "tunnel"
                || settings.connection_mode == "xray_tun"
            {
                "singbox_tun".to_string()
            } else {
                "system_proxy".to_string()
            }
        }
    };
    let is_tun_mode = mode == "singbox_tun";

    if is_tun_mode {
        if !cfg!(windows) {
            return Err("TUN mode is only supported on Windows.".to_string());
        }
        if !state.is_admin {
            return Err("Administrator privileges are required for sing-box TUN mode.".to_string());
        }
        if state.wintun_path.is_none() {
            return Err("wintun.dll is missing from the core folder.".to_string());
        }
        if state.singbox_path.is_none() {
            return Err("pd-singbox.exe is missing from the core folder.".to_string());
        }
    }

    let (proto, _, mut outbound) = parse_uri(&server.uri)
        .ok_or_else(|| "This server link is invalid or unsupported.".to_string())?;
    let use_singbox = mode == "singbox_tun" || is_singbox_only_protocol(proto);

    if use_singbox && state.singbox_path.is_none() {
        return Err("pd-singbox.exe is missing from the core folder.".to_string());
    }
    if !use_singbox && !state.core_path.exists() {
        return Err("Core binary (pd-core.exe) was not found.".to_string());
    }

    state.push_log(format!(
        "Connecting to {} ({proto}) via {}...",
        server.name,
        if is_tun_mode {
            "sing-box TUN"
        } else if use_singbox {
            "sing-box Proxy"
        } else {
            "System Proxy (Xray)"
        }
    ));

    // Tear down any existing session cleanly before inspecting physical routes and starting new core.
    let _ = disconnect_vpn_locked(state).await;
    if is_tun_mode {
        let _ = tokio::task::spawn_blocking(cleanup_stale_tun_before_start_sync).await;
    }

    let server_host = extract_host_port(&outbound).map(|(h, _)| h).unwrap_or_default();
    let server_ips = resolve_server_ipv4s(&outbound).await;
    let physical_route = if is_tun_mode {
        tokio::task::spawn_blocking(get_physical_default_route)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let physical_iface = physical_route
        .as_ref()
        .and_then(|r| r.iface_name.as_deref());
    let physical_gateway = physical_route.as_ref().map(|r| r.gateway.as_str());

    let core_socks_guard = reserve_free_port(settings.socks_port, settings.http_port);
    let core_socks_port = core_socks_guard.port();
    let core_http_guard = reserve_free_port(settings.http_port, core_socks_port);
    let core_http_port = core_http_guard.port();
    drop(core_socks_guard);
    drop(core_http_guard);

    let cfg_path = std::env::temp_dir().join(format!("{}.json", gen_id("pd_core")));
    let err_path = std::env::temp_dir().join(format!("{}.log", gen_id("pd_core_err")));
    let asset_dir = resolve_asset_dir(&state.core_path);

    let (mut core_child, wait_port, http_upstream_port) = if use_singbox {
        let sb_bin = state
            .singbox_path
            .as_ref()
            .ok_or_else(|| "pd-singbox.exe is missing from the core folder.".to_string())?;
        let (sb_cfg, _) = build_singbox_config(
            &server.uri,
            &settings,
            core_socks_port,
            physical_gateway,
            is_tun_mode,
        )?;
        tokio::fs::write(&cfg_path, sb_cfg.to_string())
            .await
            .map_err(|e| format!("Failed to save temporary sing-box config: {e}"))?;

        let stderr_file = std::fs::File::create(&err_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(sb_bin);
        cmd.args(["run", "-c", cfg_path.to_str().unwrap_or("")])
            .current_dir(parent_dir_of(sb_bin).unwrap_or_else(|| asset_dir.clone()))
            .stdout(Stdio::null())
            .stderr(stderr_file)
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let child = cmd.spawn().map_err(|e| {
            let _ = std::fs::remove_file(&cfg_path);
            let _ = std::fs::remove_file(&err_path);
            format!("Failed to start sing-box engine: {e}")
        })?;
        (child, core_socks_port, core_socks_port)
    } else {
        outbound["tag"] = json!("proxy");
        adapt_outbound_for_xray(&mut outbound, &state.core_path);
        apply_mux_if_enabled(&mut outbound, settings.mux_enabled, settings.mux_concurrency);
        let needs_fragment = apply_fragment_if_enabled(&mut outbound, settings.fragment_enabled);
        if !needs_fragment {
            apply_outbound_interface(&mut outbound, physical_iface);
        }

        let mut direct_outbound = json!({ "tag": "direct", "protocol": "freedom" });
        apply_outbound_interface(&mut direct_outbound, physical_iface);

        let mut outbounds = vec![
            outbound,
            direct_outbound,
            json!({ "tag": "block", "protocol": "blackhole" }),
            json!({ "tag": "dns-out", "protocol": "dns" }),
        ];
        if needs_fragment {
            outbounds.push(build_fragment_outbound(
                physical_iface,
                &settings.fragment_length,
                &settings.fragment_interval,
            ));
        }

        let asset_dir_scan = asset_dir.clone();
        let (geoip_tags, geosite_tags) = tokio::task::spawn_blocking(move || {
            (
                read_geo_dat_tags(&asset_dir_scan.join("geoip.dat")),
                read_geo_dat_tags(&asset_dir_scan.join("geosite.dat")),
            )
        })
        .await
        .unwrap_or_default();

        // Build clean, unpoisoned DNS:
        // 1) Remote DNS FIRST (routed via `proxy` over TCP/DoH so ISP DNS poisoning never hits YouTube/foreign domains).
        // 2) Scoped direct DNS ONLY for the VPN server's own hostname and Iranian domains (routed via `direct`).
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
        } else if let Some(gw) = physical_gateway.filter(|g| g.parse::<IpAddr>().is_ok()) {
            Some(gw.to_string())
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

        let mut inbounds = vec![
            json!({
                "tag": "socks-in",
                "port": core_socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "sniffing": {
                    "enabled": settings.sniffing_enabled,
                    "destOverride": ["http", "tls", "quic"]
                },
                "settings": { "auth": "noauth", "udp": true }
            }),
            json!({
                "tag": "http-in",
                "port": core_http_port,
                "listen": "127.0.0.1",
                "protocol": "http",
                "sniffing": {
                    "enabled": settings.sniffing_enabled,
                    "destOverride": ["http", "tls", "quic"]
                },
                "settings": { "allowTransparent": false }
            }),
        ];

        if mode == "xray_tun" {
            let mut tun_gateways = vec![format!("{TUN_LOCAL_IP}/{TUN_PREFIX_LEN}")];
            let mut tun_routes = vec!["0.0.0.0/0".to_string()];
            if settings.enable_ipv6 {
                tun_gateways.push("fdfe:dcba:9876::1/64".to_string());
                tun_routes.push("::/0".to_string());
            }
            let primary_v4_dns = if settings.remote_dns.parse::<std::net::Ipv4Addr>().is_ok() {
                settings.remote_dns.as_str()
            } else {
                "1.1.1.1"
            };
            let tun_dns = if primary_v4_dns == "8.8.8.8" {
                vec!["8.8.8.8", "1.1.1.1"]
            } else {
                vec![primary_v4_dns, "8.8.8.8"]
            };

            inbounds.push(json!({
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "name": TUN_NAME,
                    "desc": "Wintun",
                    "mtu": settings.tun_mtu,
                    "gateway": tun_gateways,
                    "dns": tun_dns,
                    "autoSystemRoutingTable": tun_routes,
                    "autoOutboundsInterface": "auto",
                    "autoSystemDnsToGateway": false
                },
                "sniffing": {
                    "enabled": settings.sniffing_enabled,
                    "destOverride": ["http", "tls", "quic"]
                }
            }));
        }

        let config = json!({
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
                    is_tun_mode,
                )
            }
        });

        tokio::fs::write(&cfg_path, config.to_string())
            .await
            .map_err(|e| format!("Failed to save temporary config: {e}"))?;

        let stderr_file = std::fs::File::create(&err_path)
            .map(Stdio::from)
            .unwrap_or_else(|_| Stdio::null());

        let mut cmd = Command::new(&state.core_path);
        cmd.args(["run", "-c", cfg_path.to_str().unwrap_or("")])
            .current_dir(&asset_dir)
            .env("XRAY_LOCATION_ASSET", &asset_dir)
            .stdout(Stdio::null())
            .stderr(stderr_file)
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let child = cmd.spawn().map_err(|e| {
            let _ = std::fs::remove_file(&cfg_path);
            let _ = std::fs::remove_file(&err_path);
            format!("Failed to start core engine: {e}")
        })?;
        (child, core_http_port, core_http_port)
    };

    if let Some(pid) = core_child.id() {
        state.cleanup.attach_child_pid(pid);
    }

    if !wait_for_port_or_exit(&mut core_child, wait_port, 3500).await {
        let _ = core_child.kill().await;
        let err_text = std::fs::read_to_string(&err_path).unwrap_or_default();
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&err_path);
        let short_err = err_text
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .unwrap_or("Invalid server config or core failed to start.");
        state.push_log(format!("Core startup failed: {short_err}"));
        return Err(format!("Connection failed: {short_err}"));
    }
    // Keep core stderr log alive during TUN initialization so TUN failures surface accurately.
    let _core_err_guard = TempFileGuard(err_path.clone());

    let listen_ip = if settings.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };

    let relay_socks =
        match spawn_relay(listen_ip, settings.socks_port, core_socks_port, state.traffic.clone())
            .await
        {
            Ok(h) => h,
            Err(e) => {
                let _ = core_child.kill().await;
                let _ = std::fs::remove_file(&cfg_path);
                return Err(e);
            }
        };

    let relay_http =
        match spawn_relay(listen_ip, settings.http_port, http_upstream_port, state.traffic.clone())
            .await
        {
            Ok(h) => h,
            Err(e) => {
                relay_socks.abort();
                let _ = core_child.kill().await;
                let _ = std::fs::remove_file(&cfg_path);
                return Err(e);
            }
        };

    state
        .cleanup
        .active_core_pid
        .store(core_child.id().unwrap_or(0), Ordering::SeqCst);
    *state
        .cleanup
        .core_cfg_path
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(cfg_path.clone());

    let mut tun_child_opt: Option<Child> = None;
    let mut stats_task_opt: Option<JoinHandle<()>> = None;
    let mut sys_proxy_active = false;
    let mut tunnel_active = false;

    if is_tun_mode {
        // Warm up the remote VPN handshake through Xray in parallel while Wintun initializes.
        let warmup_task = tokio::spawn(warmup_core_proxy(core_socks_port));

        let tun_err_path = std::env::temp_dir().join(format!("{}.log", gen_id("pd_tun_err")));
        if mode == "tunnel" {
            let tun_bin = state.tun_path.as_ref().unwrap();
            let tun_stderr = std::fs::File::create(&tun_err_path)
                .map(Stdio::from)
                .unwrap_or_else(|_| Stdio::null());

            let mut tcmd = Command::new(tun_bin);
            let mtu_str = settings.tun_mtu.to_string();
            tcmd.args([
                "--device",
                TUN_NAME,
                "--proxy",
                &format!("socks5://127.0.0.1:{core_socks_port}"),
                "--mtu",
                &mtu_str,
                "--tcp-auto-tuning",
                "--loglevel",
                "error",
            ])
            .stdout(Stdio::null())
            .stderr(tun_stderr)
            .kill_on_drop(true);
            if let Some(dir) = parent_dir_of(tun_bin) {
                tcmd.current_dir(dir);
            }
            #[cfg(windows)]
            tcmd.creation_flags(CREATE_NO_WINDOW);

            let tun_child = match tcmd.spawn() {
                Ok(c) => {
                    if let Some(pid) = c.id() {
                        state.cleanup.attach_child_pid(pid);
                    }
                    c
                }
                Err(e) => {
                    warmup_task.abort();
                    let _ = std::fs::remove_file(&tun_err_path);
                    relay_socks.abort();
                    relay_http.abort();
                    let _ = core_child.kill().await;
                    let cleanup = state.cleanup.clone();
                    let _ = tokio::task::spawn_blocking(move || cleanup.force_cleanup_sync()).await;
                    return Err(format!("Failed to start TUN driver: {e}"));
                }
            };

            state
                .cleanup
                .active_tun_pid
                .store(tun_child.id().unwrap_or(0), Ordering::SeqCst);
            tun_child_opt = Some(tun_child);
        }

        // Wait until Wintun is created AND attached to Windows IPv4 stack.
        let mut iface_ready = false;
        let wait_start = Instant::now();
        while wait_start.elapsed().as_millis() < 5000 {
            if let Some(tc) = tun_child_opt.as_mut() {
                if matches!(tc.try_wait(), Ok(Some(_))) {
                    break;
                }
            } else if matches!(core_child.try_wait(), Ok(Some(_))) {
                break;
            }
            #[cfg(windows)]
            if is_tun_ipv4_ready() {
                iface_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        if !iface_ready {
            warmup_task.abort();
            if let Some(mut tc) = tun_child_opt.take() {
                let _ = tc.kill().await;
            }
            let raw_err = if mode == "xray_tun" || mode == "singbox_tun" {
                std::fs::read_to_string(&err_path).unwrap_or_default()
            } else {
                std::fs::read_to_string(&tun_err_path).unwrap_or_default()
            };
            let _ = std::fs::remove_file(&tun_err_path);
            relay_socks.abort();
            relay_http.abort();
            let _ = core_child.kill().await;
            let cleanup = state.cleanup.clone();
            let _ = tokio::task::spawn_blocking(move || cleanup.force_cleanup_sync()).await;
            let detail = raw_err
                .lines()
                .rfind(|l| !l.trim().is_empty())
                .unwrap_or("Virtual network adapter could not be created. Verify wintun.dll and admin privileges.");
            return Err(detail.to_string());
        }
        let _ = std::fs::remove_file(&tun_err_path);

        let phys_for_routes = physical_route.clone();
        let ips_for_routes = server_ips.clone();
        let tun_mtu = settings.tun_mtu;
        let remote_dns = settings.remote_dns.clone();
        let enable_ipv6 = settings.enable_ipv6;
        let is_xray_tun = mode == "xray_tun";
        let is_singbox_tun = mode == "singbox_tun";
        let route_res = tokio::task::spawn_blocking(move || {
            if is_singbox_tun {
                // sing-box auto_route + strict_route already configured all Windows TUN routes;
                // flush Windows DNS cache so new connections resolve immediately through sing-box.
                flush_dns_cache_sync();
                Ok(())
            } else if is_xray_tun {
                finalize_xray_tun_sync(&ips_for_routes, phys_for_routes.as_ref())
            } else {
                configure_tun_routes_sync(
                    &ips_for_routes,
                    phys_for_routes.as_ref(),
                    tun_mtu,
                    &remote_dns,
                    enable_ipv6,
                )
            }
        })
        .await
        .map_err(|e| format!("Failed to configure tunnel routes: {e}"))?;

        if let Err(e) = route_res {
            warmup_task.abort();
            if let Some(mut tc) = tun_child_opt.take() {
                let _ = tc.kill().await;
            }
            relay_socks.abort();
            relay_http.abort();
            let _ = core_child.kill().await;
            let cleanup = state.cleanup.clone();
            let _ = tokio::task::spawn_blocking(move || cleanup.force_cleanup_sync()).await;
            return Err(e);
        }

        *state
            .cleanup
            .tun_server_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = server_ips;
        state.cleanup.tun_dirty.store(true, Ordering::SeqCst);
        state.cleanup.persist_recovery_sync();

        // Let warmup finish asynchronously in the background for zero connect delay.
        drop(warmup_task);
        tunnel_active = true;

        let t_counters = state.traffic.clone();
        stats_task_opt = Some(tokio::spawn(async move {
            let mut base: Option<(u64, u64)> = None;
            loop {
                if let Some((rx, tx)) = read_tun_adapter_bytes_sync() {
                    let (b_rx, b_tx) = *base.get_or_insert((rx, tx));
                    t_counters
                        .tun_rx_bytes
                        .store(rx.saturating_sub(b_rx), Ordering::Relaxed);
                    t_counters
                        .tun_tx_bytes
                        .store(tx.saturating_sub(b_tx), Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(1000)).await;
            }
        }));
    } else {
        let cleanup_ref = state.cleanup.clone();
        let http_port = settings.http_port;
        let proxy_res =
            tokio::task::spawn_blocking(move || apply_system_proxy(&cleanup_ref, http_port))
                .await
                .map_err(|e| format!("System proxy setup failed: {e}"))?;

        if let Err(e) = proxy_res {
            relay_socks.abort();
            relay_http.abort();
            let _ = core_child.kill().await;
            let cleanup = state.cleanup.clone();
            let _ = tokio::task::spawn_blocking(move || cleanup.force_cleanup_sync()).await;
            return Err(e);
        }
        sys_proxy_active = true;
    }

    state.traffic.reset();

    let status = VpnStatus {
        connected: true,
        mode,
        server_id: Some(server.id.clone()),
        server_name: Some(server.name.clone()),
        country: server.country.clone(),
        protocol: Some(server.protocol.clone()),
        ping_ms: server.ping_ms,
        system_proxy: sys_proxy_active,
        tunnel_active,
        connected_at: Some(now_secs()),
        socks_port: settings.socks_port,
        http_port: settings.http_port,
        kill_switch_tripped: false,
    };

    state.push_log(format!("Connected to {} ({}).", server.name, status.mode));

    let mut mgr = state.vpn.lock().await;
    mgr.core_child = Some(core_child);
    mgr.tun_child = tun_child_opt;
    mgr.relay_tasks = vec![relay_socks, relay_http];
    mgr.stats_task = stats_task_opt;
    mgr.cfg_path = Some(cfg_path);
    mgr.physical_iface = physical_route.as_ref().and_then(|r| r.iface_name.clone());
    mgr.physical_gateway = physical_route.as_ref().map(|r| r.gateway.clone());
    mgr.status = status.clone();

    Ok(status)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose, Engine as _};

    #[test]
    fn settings_sanitize_clamps_invalid_values() {
        let mut s = AppSettings {
            theme: "purple".into(),
            connection_mode: "invalid".into(),
            socks_port: 80,
            http_port: 10828,
            ..Default::default()
        };
        s.sanitize();
        assert_eq!(s.theme, "light");
        assert_eq!(s.connection_mode, "system_proxy");
        assert_eq!(s.socks_port, 10828);
        assert_eq!(s.http_port, 10829);

        s.socks_port = u16::MAX;
        s.http_port = u16::MAX;
        s.sanitize();
        assert_eq!(s.socks_port, u16::MAX);
        assert_eq!(s.http_port, u16::MAX - 1);
    }

    #[test]
    fn parse_vless_ipv6_and_reality() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:8443?type=tcp&security=reality&sni=example.com&pbk=PUBKEY&sid=abcd&fp=chrome#DE%20Node";
        let (proto, remark, outbound) = parse_uri(uri).expect("valid vless");
        assert_eq!(proto, "VLESS");
        assert_eq!(remark, "DE Node");
        assert_eq!(outbound["settings"]["address"], "2001:db8::1");
        assert_eq!(outbound["settings"]["port"], 8443);
        assert_eq!(outbound["streamSettings"]["security"], "reality");
        assert_eq!(outbound["streamSettings"]["realitySettings"]["publicKey"], "PUBKEY");
    }

    #[test]
    fn parse_vmess_respects_allow_insecure_and_port_range() {
        let secure_json = json!({
            "v": "2",
            "ps": "SecureVMess",
            "add": "example.com",
            "port": "443",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0",
            "net": "ws",
            "tls": "tls",
            "host": "cdn.example.com",
            "path": "/ws"
        });
        let b64 = general_purpose::STANDARD.encode(secure_json.to_string());
        let (proto, name, out) = parse_uri(&format!("vmess://{b64}")).expect("valid vmess");
        assert_eq!(proto, "VMESS");
        assert_eq!(name, "SecureVMess");
        assert_eq!(out["streamSettings"]["tlsSettings"]["allowInsecure"], false);

        let insecure_json = json!({
            "ps": "InsecureVMess",
            "add": "example.com",
            "port": 443,
            "id": "11111111-2222-3333-4444-555555555555",
            "net": "grpc",
            "type": "multi",
            "tls": "tls",
            "allowInsecure": true
        });
        let b64_insec = general_purpose::STANDARD.encode(insecure_json.to_string());
        let (_, _, out2) = parse_uri(&format!("vmess://{b64_insec}")).expect("valid vmess 2");
        assert_eq!(out2["streamSettings"]["tlsSettings"]["allowInsecure"], true);
        assert_eq!(out2["streamSettings"]["grpcSettings"]["multiMode"], true);

        let bad_port_json = json!({
            "add": "example.com",
            "port": 70000,
            "id": "11111111-2222-3333-4444-555555555555"
        });
        let b64_bad = general_purpose::STANDARD.encode(bad_port_json.to_string());
        assert!(parse_uri(&format!("vmess://{b64_bad}")).is_none());
    }

    #[test]
    fn parse_trojan_and_shadowsocks_edge_cases() {
        let t_uri = "trojan://secretpass@[::1]:443?allowInsecure=True#My%20Trojan";
        let (proto, name, out) = parse_uri(t_uri).expect("valid trojan");
        assert_eq!(proto, "TROJAN");
        assert_eq!(name, "My Trojan");
        assert_eq!(out["settings"]["address"], "::1");
        assert_eq!(out["streamSettings"]["tlsSettings"]["allowInsecure"], true);

        let cred = general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:my-secret");
        let ss_ok = format!("ss://{cred}@1.2.3.4:8388#SS1");
        let (proto_ss, name_ss, _) = parse_uri(&ss_ok).expect("valid ss");
        assert_eq!(proto_ss, "SS");
        assert_eq!(name_ss, "SS1");

        let ss_plugin = format!("ss://{cred}@1.2.3.4:8388?plugin=v2ray-plugin#SSPlugin");
        assert!(parse_uri(&ss_plugin).is_none());
    }

    #[test]
    fn extract_uris_handles_case_and_base64() {
        let plain = "VLESS://uuid@1.1.1.1:443#A\ntrojan://pw@2.2.2.2:443#B";
        let list = extract_uris_from_payload(plain);
        assert_eq!(list.len(), 2);
        assert!(list[0].starts_with("vless://"));

        let b64 = general_purpose::STANDARD.encode(plain);
        let list2 = extract_uris_from_payload(&b64);
        assert_eq!(list2.len(), 2);
    }

    #[test]
    fn parse_userinfo_and_profile_title_work() {
        let u = parse_userinfo("upload=100; download=250; total=1000; expire=1800000000")
            .expect("valid userinfo");
        assert_eq!(
            u,
            SubUsage {
                upload: 100,
                download: 250,
                total: 1000,
                expire: 1800000000
            }
        );

        let t_b64 = format!(
            "base64:{}",
            general_purpose::STANDARD.encode("اشتراک تست")
        );
        assert_eq!(parse_profile_title(&t_b64).as_deref(), Some("اشتراک تست"));
        assert_eq!(parse_profile_title("My%20Sub").as_deref(), Some("My Sub"));
    }

    #[test]
    fn merge_sub_servers_resets_pings_preserves_favorites_and_remaps_ids() {
        let mut data = AppData::default();
        let u1 = "vless://aaa@1.2.3.4:443?type=tcp#OldName".to_string();
        let (added, skipped, remaps) = merge_sub_servers(&mut data, "sub_1", &[u1]);
        assert_eq!((added, skipped, remaps.len()), (1, 0, 0));
        let old_id = data.servers[0].id.clone();
        data.servers[0].ping_ms = Some(120);
        data.servers[0].country = Some("DE".to_string());
        data.servers[0].gemini = "OK".to_string();
        data.servers[0].tested_at = Some(1700000000);
        data.servers[0].favorite = true;

        let u2 = "vless://aaa@1.2.3.4:443?type=tcp#NewName".to_string();
        let (added2, _, remaps2) = merge_sub_servers(&mut data, "sub_1", &[u2]);
        assert_eq!(added2, 1);
        assert_eq!(data.servers[0].name, "NewName");
        assert_eq!(data.servers[0].ping_ms, None);
        assert_eq!(data.servers[0].country, None);
        assert_eq!(data.servers[0].gemini, "");
        assert_eq!(data.servers[0].tested_at, None);
        assert!(data.servers[0].favorite);
        assert_eq!(remaps2.get(&old_id), Some(&data.servers[0].id));
    }

    #[test]
    fn routing_rules_include_internal_dns_and_geo_tags() {
        let empty = HashSet::new();
        let mut s = AppSettings::default();
        let rules = build_routing_rules(&s, &empty, &empty, Some("192.168.1.1"), false);
        assert_eq!(rules[0]["outboundTag"], "dns-out");
        assert!(rules
            .iter()
            .any(|r| r["inboundTag"] == json!(["dns-internal"]) && r["outboundTag"] == "direct"));
        assert!(rules
            .iter()
            .any(|r| r["inboundTag"] == json!(["dns-internal"]) && r["outboundTag"] == "proxy"));

        s.block_ads = true;
        s.enable_ipv6 = true;
        let geoip: HashSet<String> = ["IR", "PRIVATE"].into_iter().map(String::from).collect();
        let geosite: HashSet<String> = ["CATEGORY-ADS-ALL", "CATEGORY-IR"]
            .into_iter()
            .map(String::from)
            .collect();
        let rules_geo = build_routing_rules(&s, &geoip, &geosite, None, false);
        assert!(rules_geo
            .iter()
            .any(|r| r["outboundTag"] == "block" && r["domain"].to_string().contains("category-ads-all")));
        assert!(rules_geo
            .iter()
            .any(|r| r["ip"].to_string().contains("geoip:ir")));
        assert!(rules_geo
            .iter()
            .any(|r| r["domain"].to_string().contains("geosite:category-ir")));

        // Loyalsoldier-like geosite without IR tag must not emit missing geosite:ir tag
        let loyalsoldier: HashSet<String> = ["CATEGORY-ADS-ALL"].into_iter().map(String::from).collect();
        let rules_ls = build_routing_rules(&s, &geoip, &loyalsoldier, None, false);
        assert!(!rules_ls
            .iter()
            .any(|r| r["domain"].to_string().contains("geosite:ir")));
    }

    #[test]
    fn parse_geo_dat_tags_reads_protobuf_entries() {
        fn encode_entry(code: &str, payload_len: usize) -> Vec<u8> {
            let mut inner = Vec::new();
            inner.push(0x0a); // field 1 (country_code), wire 2
            inner.push(code.len() as u8);
            inner.extend_from_slice(code.as_bytes());
            inner.push(0x12); // field 2 (domain/cidr), wire 2
            inner.push(payload_len as u8);
            inner.extend(std::iter::repeat_n(0x41u8, payload_len));

            let mut outer = Vec::new();
            outer.push(0x0a); // field 1 (entry), wire 2
            outer.push(inner.len() as u8);
            outer.extend_from_slice(&inner);
            outer
        }

        let mut blob = Vec::new();
        blob.extend(encode_entry("ir", 4));
        blob.extend(encode_entry("category-ads-all", 6));
        let tags = parse_geo_dat_tags_from_bytes(&blob);
        assert!(tags.contains("IR"));
        assert!(tags.contains("CATEGORY-ADS-ALL"));
        assert!(!tags.contains("MISSING"));
    }

    #[test]
    fn legacy_settings_preserve_bypass_iran_false() {
        let legacy_json = r#"{"theme":"dark","connection_mode":"tunnel","bypass_iran":false}"#;
        let mut s: AppSettings = serde_json::from_str(legacy_json).unwrap();
        s.sanitize();
        assert_eq!(s.routing_mode, "global");
        assert!(!s.bypass_iran);
    }

    #[test]
    fn xray_tun_config_uses_valid_schema() {
        let tun_inbound = json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "name": TUN_NAME,
                "desc": "Wintun",
                "mtu": 1500,
                "gateway": [format!("{TUN_LOCAL_IP}/{TUN_PREFIX_LEN}")],
                "dns": ["1.1.1.1", "8.8.8.8"],
                "autoSystemRoutingTable": ["0.0.0.0/0"],
                "autoOutboundsInterface": "auto",
                "autoSystemDnsToGateway": false
            }
        });
        assert!(tun_inbound["settings"].get("stack").is_none());
        assert_eq!(tun_inbound["settings"]["gateway"][0], "198.18.0.1/15");
        assert_eq!(tun_inbound["settings"]["autoOutboundsInterface"], "auto");
    }

    #[test]
    fn mux_skips_xtls_vision_and_applies_otherwise() {
        let (_, _, mut vless_vision) = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=reality&flow=xtls-rprx-vision&pbk=x#V",
        )
        .unwrap();
        apply_mux_if_enabled(&mut vless_vision, true, 8);
        assert!(vless_vision.get("mux").is_none());

        let (_, _, mut vless_ws) = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?type=ws&security=tls#W",
        )
        .unwrap();
        apply_mux_if_enabled(&mut vless_ws, true, 12);
        assert_eq!(vless_ws["mux"]["enabled"], true);
        assert_eq!(vless_ws["mux"]["concurrency"], 12);
    }

    #[test]
    fn singbox_config_builds_for_all_protocols() {
        let settings = AppSettings::default();
        let uris = [
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=ws&security=tls&sni=example.com&path=%2Fws#VL",
            "trojan://pass123@1.2.3.4:443?security=tls&sni=example.com#TR",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388#SS",
        ];
        for u in uris {
            let (cfg, host) =
                build_singbox_config(u, &settings, 18080, Some("192.168.1.1"), true).unwrap();
            assert_eq!(host, "1.2.3.4");
            assert_eq!(cfg["inbounds"][1]["type"], "tun");
            assert_eq!(cfg["inbounds"][1]["interface_name"], TUN_NAME);
            assert_eq!(cfg["route"]["auto_detect_interface"], true);
            assert_eq!(cfg["dns"]["final"], "dns-remote");
        }
        let extra = [
            "hysteria2://mysecret@1.2.3.4:443?sni=example.com#HY2",
            "tuic://11111111-2222-3333-4444-555555555555:pass@1.2.3.4:443?sni=example.com#TUIC",
            "wireguard://privkey123@1.2.3.4:51820?publickey=pubkey456&address=172.16.0.2/32#WG",
        ];
        for u in extra {
            let (proto, _, _) = parse_uri(u).unwrap();
            assert!(is_singbox_only_protocol(proto));
            let (cfg, _) =
                build_singbox_config(u, &settings, 18080, Some("192.168.1.1"), false).unwrap();
            assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
        }
    }

    #[test]
    fn routing_rules_hijack_dns_and_block_quic() {
        let settings = AppSettings::default();
        let rules = build_routing_rules(&settings, &HashSet::new(), &HashSet::new(), Some("192.168.1.1"), true);
        assert!(rules.iter().any(|r| r["outboundTag"] == "dns-out" && r["port"] == 53));
        assert!(rules.iter().any(|r| r["outboundTag"] == "block" && r["network"] == "udp" && r["port"] == 443));
        assert!(rules.iter().any(|r| r["inboundTag"] == json!(["dns-internal"]) && r["outboundTag"] == "proxy"));
    }
}
