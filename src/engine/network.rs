use std::collections::HashSet;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream};
use tokio::task::JoinHandle;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use super::{
    CleanupState, ProxyBackup, TrafficCounters, CREATE_NO_WINDOW, NEXT_PORT, RESERVED_PORTS,
    TUN_GATEWAY_IP, TUN_GATEWAY_OCTETS, TUN_LOCAL_IP, TUN_LOCAL_OCTETS, TUN_MASK, TUN_NAME,
    TUN_PREFIX_LEN,
};
#[cfg(windows)]
use super::to_wide_null;
#[cfg(windows)]
pub fn check_is_admin() -> bool {
    std::process::Command::new("net")
        .arg("session")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn check_is_admin() -> bool {
    false
}

#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Executable path not found: {e}"))?;
    let exe_escaped = exe.to_string_lossy().replace('\'', "''");
    let script =
        format!("Start-Process -FilePath '{exe_escaped}' -ArgumentList '--elevated' -Verb RunAs");
    let status = std::process::Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("Failed to request administrator privileges: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("Administrator permission was denied.".to_string())
    }
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("This feature is only available on Windows.".to_string())
}

pub(crate) struct TempFileGuard(pub(crate) PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) struct PortGuard(u16);

impl PortGuard {
    pub(crate) fn port(&self) -> u16 {
        self.0
    }
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        if let Some(set) = RESERVED_PORTS.get() {
            set.lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.0);
        }
    }
}

pub(crate) fn reserve_free_port(avoid_a: u16, avoid_b: u16) -> PortGuard {
    let set = RESERVED_PORTS.get_or_init(|| std::sync::Mutex::new(HashSet::new()));
    for _ in 0..32 {
        if let Ok(listener) = TcpListener::bind("127.0.0.1:0") {
            if let Ok(addr) = listener.local_addr() {
                let p = addr.port();
                if p != avoid_a && p != avoid_b {
                    let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.insert(p) {
                        return PortGuard(p);
                    }
                }
            }
        }
    }
    loop {
        let p = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        let p = if p < 20000 { 22000 } else { p };
        if p == avoid_a || p == avoid_b {
            continue;
        }
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if guard.insert(p) {
            return PortGuard(p);
        }
    }
}

// ---------------------------------------------------------------------------
// Windows System Proxy & Native IP Helper / Tunnel Route Helpers
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn refresh_wininet() {
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(windows)]
pub(crate) fn kill_pid_sync(pid: u32) {
    let mut cmd = std::process::Command::new("taskkill");
    cmd.args(["/F", "/PID", &pid.to_string(), "/T"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

#[cfg(not(windows))]
pub(crate) fn kill_pid_sync(_pid: u32) {}

#[cfg(windows)]
pub(crate) fn run_hidden(program: &str, args: &[&str]) -> bool {
    std::process::Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(windows)]
fn reg_key_path() -> &'static str {
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
}

#[cfg(windows)]
fn reg_query_value(name: &str) -> Option<(String, String)> {
    let output = std::process::Command::new("reg")
        .args(["query", reg_key_path(), "/v", name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(name) {
            if let Some(pos) = trimmed.find("REG_DWORD") {
                let val = trimmed[pos + "REG_DWORD".len()..].trim().to_string();
                return Some(("REG_DWORD".to_string(), val));
            }
            if let Some(pos) = trimmed.find("REG_SZ") {
                let val = trimmed[pos + "REG_SZ".len()..].trim().to_string();
                return Some(("REG_SZ".to_string(), val));
            }
        }
    }
    None
}

#[cfg(windows)]
fn reg_set_dword(name: &str, value: u32) -> bool {
    run_hidden(
        "reg",
        &[
            "add",
            reg_key_path(),
            "/v",
            name,
            "/t",
            "REG_DWORD",
            "/d",
            &value.to_string(),
            "/f",
        ],
    )
}

#[cfg(windows)]
fn reg_set_sz(name: &str, value: &str) -> bool {
    run_hidden(
        "reg",
        &["add", reg_key_path(), "/v", name, "/t", "REG_SZ", "/d", value, "/f"],
    )
}

#[cfg(windows)]
fn reg_delete_value(name: &str) {
    let _ = run_hidden("reg", &["delete", reg_key_path(), "/v", name, "/f"]);
}

#[cfg(windows)]
fn read_proxy_backup() -> ProxyBackup {
    let proxy_enable = reg_query_value("ProxyEnable")
        .and_then(|(_, v)| {
            let clean = v
                .strip_prefix("0x")
                .or_else(|| v.strip_prefix("0X"))
                .unwrap_or(&v);
            u32::from_str_radix(clean, 16).ok()
        })
        .unwrap_or(0);
    let proxy_server = reg_query_value("ProxyServer").map(|(_, v)| v);
    let proxy_override = reg_query_value("ProxyOverride").map(|(_, v)| v);
    ProxyBackup {
        proxy_enable,
        proxy_server,
        proxy_override,
    }
}

#[cfg(windows)]
pub fn apply_system_proxy(cleanup: &CleanupState, http_port: u16) -> Result<(), String> {
    if !cleanup.proxy_dirty.load(Ordering::SeqCst) {
        let backup = read_proxy_backup();
        *cleanup
            .proxy_backup
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(backup);
    }

    let addr = format!("127.0.0.1:{http_port}");
    let override_list = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    if !reg_set_sz("ProxyServer", &addr)
        || !reg_set_sz("ProxyOverride", override_list)
        || !reg_set_dword("ProxyEnable", 1)
    {
        return Err("Failed to configure Windows system proxy.".to_string());
    }
    refresh_wininet();
    cleanup.proxy_dirty.store(true, Ordering::SeqCst);
    cleanup.persist_recovery_sync();
    Ok(())
}

#[cfg(not(windows))]
pub fn apply_system_proxy(_cleanup: &CleanupState, _http_port: u16) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub fn restore_system_proxy(backup: Option<ProxyBackup>) {
    if let Some(b) = backup {
        reg_set_dword("ProxyEnable", b.proxy_enable);
        match b.proxy_server {
            Some(s) if !s.is_empty() => {
                reg_set_sz("ProxyServer", &s);
            }
            _ => reg_delete_value("ProxyServer"),
        }
        match b.proxy_override {
            Some(o) if !o.is_empty() => {
                reg_set_sz("ProxyOverride", &o);
            }
            _ => reg_delete_value("ProxyOverride"),
        }
    } else {
        reg_set_dword("ProxyEnable", 0);
    }
    refresh_wininet();
}

#[cfg(not(windows))]
pub fn restore_system_proxy(_backup: Option<ProxyBackup>) {}

#[derive(Clone, Debug)]
pub(crate) struct PhysicalRoute {
    pub(crate) gateway: String,
    gateway_octets: [u8; 4],
    pub(crate) iface_name: Option<String>,
    if_luid: Option<u64>,
}

#[cfg(windows)]
fn ipv4_sockaddr_inet(octets: [u8; 4]) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_INET {
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
    };
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(octets),
                },
            },
            sin_zero: [0; 8],
        },
    }
}

#[cfg(windows)]
pub(crate) fn flush_dns_cache_sync() {
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
        fn GetProcAddress(
            module: *mut std::ffi::c_void,
            proc_name: *const std::ffi::c_char,
        ) -> *const std::ffi::c_void;
        fn FreeLibrary(module: *mut std::ffi::c_void) -> i32;
    }

    let mut flushed = false;
    unsafe {
        let lib = LoadLibraryA(c"dnsapi.dll".as_ptr());
        if !lib.is_null() {
            let sym = GetProcAddress(lib, c"DnsFlushResolverCache".as_ptr());
            if !sym.is_null() {
                let func: unsafe extern "system" fn() -> i32 = std::mem::transmute(sym);
                let _ = func();
                flushed = true;
            }
            FreeLibrary(lib);
        }
    }
    if !flushed {
        let _ = run_hidden("ipconfig", &["/flushdns"]);
    }
}

#[cfg(windows)]
fn interface_alias_from_index(if_index: u32) -> (Option<String>, Option<u64>) {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        if ConvertInterfaceIndexToLuid(if_index, &mut luid) != NO_ERROR {
            return (None, None);
        }
        let luid_val = luid.Value;
        let mut buf = [0u16; 257];
        if ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) != NO_ERROR {
            return (None, Some(luid_val));
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..len]).trim().to_string();
        if name.is_empty() {
            (None, Some(luid_val))
        } else {
            (Some(name), Some(luid_val))
        }
    }
}

#[cfg(windows)]
pub(crate) fn get_physical_default_route() -> Option<PhysicalRoute> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpForwardTable, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
    };

    unsafe {
        let mut size: u32 = 0;
        let ret = GetIpForwardTable(std::ptr::null_mut(), &mut size, 0);
        if ret == ERROR_INSUFFICIENT_BUFFER && size > 0 {
            let mut buf = vec![0u8; size as usize];
            let table_ptr = buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE;
            if GetIpForwardTable(table_ptr, &mut size, 0) == NO_ERROR {
                let count = (*table_ptr).dwNumEntries as usize;
                let rows_ptr = (*table_ptr).table.as_ptr();
                let mut best: Option<(u32, PhysicalRoute)> = None;

                for i in 0..count {
                    let row: MIB_IPFORWARDROW = std::ptr::read_unaligned(rows_ptr.add(i));
                    if row.dwForwardDest != 0 || row.dwForwardMask != 0 {
                        continue;
                    }
                    let gw = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());
                    let octets = gw.octets();
                    if gw.is_unspecified() || (octets[0] == 198 && octets[1] == 18) {
                        continue;
                    }
                    let (alias, luid_val) = interface_alias_from_index(row.dwForwardIfIndex);
                    if alias.as_deref() == Some(TUN_NAME) {
                        continue;
                    }
                    let metric = row.dwForwardMetric1;
                    if best.as_ref().map(|(m, _)| metric < *m).unwrap_or(true) {
                        best = Some((
                            metric,
                            PhysicalRoute {
                                gateway: gw.to_string(),
                                gateway_octets: octets,
                                iface_name: alias,
                                if_luid: luid_val,
                            },
                        ));
                    }
                }
                if let Some((_, route)) = best {
                    return Some(route);
                }
            }
        }
    }

    // Fallback to `route print` if IpHelper table lookup yielded nothing
    let output = std::process::Command::new("route")
        .args(["print", "-4", "0.0.0.0"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut best: Option<(u32, Ipv4Addr)> = None;

    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0" {
            let Ok(gw) = parts[2].parse::<Ipv4Addr>() else {
                continue;
            };
            let octets = gw.octets();
            if gw.is_unspecified() || (octets[0] == 198 && octets[1] == 18) {
                continue;
            }
            if let Ok(metric) = parts[4].parse::<u32>() {
                if best.as_ref().map(|(m, _)| metric < *m).unwrap_or(true) {
                    best = Some((metric, gw));
                }
            }
        }
    }
    best.map(|(_, gw)| PhysicalRoute {
        gateway: gw.to_string(),
        gateway_octets: gw.octets(),
        iface_name: None,
        if_luid: None,
    })
}

#[cfg(not(windows))]
pub(crate) fn get_physical_default_route() -> Option<PhysicalRoute> {
    None
}

#[cfg(windows)]
fn find_tun_luid() -> Option<windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let alias = to_wide_null(TUN_NAME);
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) == NO_ERROR && luid.Value != 0 {
            return Some(luid);
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn is_tun_ipv4_ready() -> bool {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToIndex, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
        MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let Some(luid) = find_tun_luid() else {
        return false;
    };
    unsafe {
        let mut idx: u32 = 0;
        if ConvertInterfaceLuidToIndex(&luid, &mut idx) != NO_ERROR || idx == 0 {
            return false;
        }
        let mut row = MIB_IPINTERFACE_ROW::default();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = AF_INET;
        row.InterfaceLuid = luid;
        GetIpInterfaceEntry(&mut row) == NO_ERROR
    }
}

#[cfg(windows)]
fn delete_conflicting_tun_routes_native(tun_luid_val: Option<u64>, server_ips: &[String]) {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let server_set: HashSet<[u8; 4]> = server_ips
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok().map(|ip| ip.octets()))
        .collect();

    unsafe {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table_ptr) == NO_ERROR && !table_ptr.is_null() {
            let count = (*table_ptr).NumEntries as usize;
            let rows_ptr = (*table_ptr).Table.as_ptr();
            for i in 0..count {
                let row: MIB_IPFORWARD_ROW2 = std::ptr::read_unaligned(rows_ptr.add(i));
                let dst = row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                let plen = row.DestinationPrefix.PrefixLength;
                let nh = row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();

                let is_split_default =
                    plen == 1 && (dst == [0, 0, 0, 0] || dst == [128, 0, 0, 0]);
                let is_tun_gw_route = nh == TUN_GATEWAY_OCTETS;
                let is_on_tun = tun_luid_val
                    .map(|v| row.InterfaceLuid.Value == v && plen <= 1)
                    .unwrap_or(false);
                let is_server_bypass = plen == 32 && server_set.contains(&dst);

                if is_split_default || is_tun_gw_route || is_on_tun || is_server_bypass {
                    let _ = DeleteIpForwardEntry2(&row);
                }
            }
            FreeMibTable(table_ptr as *const std::ffi::c_void);
        }
    }
}

#[cfg(windows)]
fn delete_existing_tun_ips_native(tun_luid_val: u64) {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        DeleteUnicastIpAddressEntry, FreeMibTable, GetUnicastIpAddressTable,
        MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    unsafe {
        let mut table_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_INET, &mut table_ptr) == NO_ERROR && !table_ptr.is_null() {
            let count = (*table_ptr).NumEntries as usize;
            let rows_ptr = (*table_ptr).Table.as_ptr();
            for i in 0..count {
                let row: MIB_UNICASTIPADDRESS_ROW = std::ptr::read_unaligned(rows_ptr.add(i));
                let ip = row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                if row.InterfaceLuid.Value == tun_luid_val || ip == TUN_LOCAL_OCTETS {
                    let _ = DeleteUnicastIpAddressEntry(&row);
                }
            }
            FreeMibTable(table_ptr as *const std::ffi::c_void);
        }
    }
}

#[cfg(windows)]
pub(crate) fn cleanup_stale_tun_before_start_sync() {
    let stale_luid = find_tun_luid().map(|l| unsafe { l.Value });
    delete_conflicting_tun_routes_native(stale_luid, &[]);

    if stale_luid.is_some() {
        let _ = run_hidden("taskkill", &["/F", "/IM", "pd-tun.exe", "/T"]);
        let start = Instant::now();
        while start.elapsed().as_millis() < 1200 {
            if find_tun_luid().is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn cleanup_stale_tun_before_start_sync() {}

#[cfg(windows)]
fn add_route_native(
    luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH,
    dst: [u8; 4],
    prefix_len: u8,
    next_hop: [u8; 4],
    metric: u32,
) -> Result<(), u32> {
    use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };

    unsafe {
        let mut row = MIB_IPFORWARD_ROW2::default();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix.Prefix = ipv4_sockaddr_inet(dst);
        row.DestinationPrefix.PrefixLength = prefix_len;
        row.NextHop = ipv4_sockaddr_inet(next_hop);
        row.Metric = metric;
        let err = CreateIpForwardEntry2(&row);
        if err == NO_ERROR || err == ERROR_OBJECT_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(err)
        }
    }
}

#[cfg(windows)]
pub(crate) fn configure_tun_routes_sync(
    server_ips: &[String],
    physical: Option<&PhysicalRoute>,
    tun_mtu: u16,
    remote_dns: &str,
    enable_ipv6: bool,
) -> Result<(), String> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToGuid, ConvertInterfaceLuidToIndex, CreateUnicastIpAddressEntry,
        GetIpInterfaceEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
        SetInterfaceDnsSettings, SetIpInterfaceEntry, DNS_INTERFACE_SETTINGS,
        DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER,
        DNS_SETTING_REGISTER_ADAPTER_NAME, DNS_SETTING_REGISTRATION_ENABLED, MIB_IPINTERFACE_ROW,
        MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};

    let luid = find_tun_luid().ok_or_else(|| format!("Virtual adapter {TUN_NAME} was not found."))?;
    let luid_val = unsafe { luid.Value };

    // 1. Force Metric=1 (highest DNS & routing priority), DadTransmits=0 (zero DAD wait), and MTU.
    unsafe {
        let mut if_row = MIB_IPINTERFACE_ROW::default();
        InitializeIpInterfaceEntry(&mut if_row);
        if_row.Family = AF_INET;
        if_row.InterfaceLuid = luid;
        if GetIpInterfaceEntry(&mut if_row) == NO_ERROR {
            if_row.UseAutomaticMetric = false;
            if_row.Metric = 1;
            if_row.DadTransmits = 0;
            if_row.NlMtu = tun_mtu.clamp(1280, 9000) as u32;
            if_row.SitePrefixLength = 0; // Required by Windows for AF_INET
            let _ = SetIpInterfaceEntry(&mut if_row);
        }
    }

    // 2. Remove stale IPv4 entries on TUN or conflicting 198.18.0.1 and assign 198.18.0.1/15 natively.
    delete_existing_tun_ips_native(luid_val);

    let mut ip_assigned = false;
    let mut last_ip_err: u32 = 0;
    for _ in 0..12 {
        unsafe {
            let mut ip_row = MIB_UNICASTIPADDRESS_ROW::default();
            InitializeUnicastIpAddressEntry(&mut ip_row);
            ip_row.InterfaceLuid = luid;
            ip_row.Address = ipv4_sockaddr_inet(TUN_LOCAL_OCTETS);
            ip_row.OnLinkPrefixLength = TUN_PREFIX_LEN;
            ip_row.DadState = IpDadStatePreferred;
            ip_row.SkipAsSource = false;
            let err = CreateUnicastIpAddressEntry(&ip_row);
            if err == NO_ERROR || err == ERROR_OBJECT_ALREADY_EXISTS {
                ip_assigned = true;
                break;
            }
            last_ip_err = err;
        }
        std::thread::sleep(Duration::from_millis(60));
    }

    if !ip_assigned {
        // Fallback to netsh only if native Win32 IP assignment failed
        let addr_ok = run_hidden(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "address",
                &format!("name={TUN_NAME}"),
                "source=static",
                &format!("address={TUN_LOCAL_IP}"),
                &format!("mask={TUN_MASK}"),
                "gateway=none",
            ],
        );
        if !addr_ok {
            return Err(format!(
                "Failed to assign virtual adapter IP (Windows error {last_ip_err})."
            ));
        }
    }

    // 3. Configure DNS natively via SetInterfaceDnsSettings (instant, no netsh stall).
    let primary_dns = if remote_dns.parse::<Ipv4Addr>().is_ok() {
        remote_dns
    } else {
        "1.1.1.1"
    };
    let dns_list_str = if primary_dns == "8.8.8.8" {
        "8.8.8.8,1.1.1.1".to_string()
    } else {
        format!("{primary_dns},8.8.8.8")
    };

    let dns_native_ok = unsafe {
        let mut guid = std::mem::zeroed();
        if ConvertInterfaceLuidToGuid(&luid, &mut guid) == NO_ERROR {
            let mut ns_wide = to_wide_null(&dns_list_str);
            let settings = DNS_INTERFACE_SETTINGS {
                Version: DNS_INTERFACE_SETTINGS_VERSION1,
                Flags: (DNS_SETTING_NAMESERVER
                    | DNS_SETTING_REGISTRATION_ENABLED
                    | DNS_SETTING_REGISTER_ADAPTER_NAME) as u64,
                Domain: std::ptr::null_mut(),
                NameServer: ns_wide.as_mut_ptr(),
                SearchList: std::ptr::null_mut(),
                RegistrationEnabled: 0,
                RegisterAdapterName: 0,
                EnableLLMNR: 0,
                QueryAdapterName: 0,
                ProfileNameServer: std::ptr::null_mut(),
            };
            SetInterfaceDnsSettings(guid, &settings) == NO_ERROR
        } else {
            false
        }
    };

    if !dns_native_ok {
        let _ = run_hidden(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={TUN_NAME}"),
                "source=static",
                &format!("address={primary_dns}"),
                "register=none",
                "validate=no",
            ],
        );
    }

    // 4. Clean any pre-existing conflicting split routes before adding fresh ones.
    delete_conflicting_tun_routes_native(Some(luid_val), server_ips);

    // 5. Add /32 bypass routes for every resolved VPN server IPv4 on the physical interface.
    if let Some(pr) = physical {
        let phys_luid = pr.if_luid.map(|v| NET_LUID_LH { Value: v });
        for ip_str in server_ips {
            let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
                continue;
            };
            if ip.is_loopback() {
                continue;
            }
            let added = phys_luid
                .map(|pl| add_route_native(pl, ip.octets(), 32, pr.gateway_octets, 1).is_ok())
                .unwrap_or(false);
            if !added {
                let _ = run_hidden(
                    "route",
                    &[
                        "add",
                        ip_str,
                        "mask",
                        "255.255.255.255",
                        &pr.gateway,
                        "metric",
                        "1",
                    ],
                );
            }
        }
    }

    // 6. Add non-persistent split default routes natively via on-link NextHop (0.0.0.0) for instant Layer-3 forwarding.
    let mut r1_ok = add_route_native(luid, [0, 0, 0, 0], 1, [0, 0, 0, 0], 0).is_ok()
        || add_route_native(luid, [0, 0, 0, 0], 1, TUN_GATEWAY_OCTETS, 0).is_ok();
    let mut r2_ok = add_route_native(luid, [128, 0, 0, 0], 1, [0, 0, 0, 0], 0).is_ok()
        || add_route_native(luid, [128, 0, 0, 0], 1, TUN_GATEWAY_OCTETS, 0).is_ok();

    if !r1_ok || !r2_ok {
        let mut idx: u32 = 0;
        let has_idx = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut idx) == NO_ERROR && idx != 0 };
        if has_idx {
            let idx_s = idx.to_string();
            if !r1_ok {
                r1_ok = run_hidden(
                    "route",
                    &[
                        "add",
                        "0.0.0.0",
                        "mask",
                        "128.0.0.0",
                        TUN_GATEWAY_IP,
                        "if",
                        &idx_s,
                        "metric",
                        "1",
                    ],
                );
            }
            if !r2_ok {
                r2_ok = run_hidden(
                    "route",
                    &[
                        "add",
                        "128.0.0.0",
                        "mask",
                        "128.0.0.0",
                        TUN_GATEWAY_IP,
                        "if",
                        &idx_s,
                        "metric",
                        "1",
                    ],
                );
            }
        }
    }

    if !r1_ok || !r2_ok {
        remove_tun_routes_sync(server_ips);
        return Err("Failed to add tunnel routes in Windows.".to_string());
    }

    // 7. Optional IPv6 tunnel capture (only when user explicitly enables IPv6 in settings).
    if enable_ipv6 {
        let _ = run_hidden(
            "netsh",
            &[
                "interface",
                "ipv6",
                "set",
                "interface",
                TUN_NAME,
                "metric=1",
                "dadtransmits=0",
                "store=active",
            ],
        );
        let _ = run_hidden(
            "netsh",
            &[
                "interface",
                "ipv6",
                "set",
                "address",
                &format!("interface={TUN_NAME}"),
                "address=fdfe:dcba:9876::1/64",
                "store=active",
            ],
        );
        let _ = run_hidden(
            "netsh",
            &[
                "interface",
                "ipv6",
                "add",
                "route",
                "::/1",
                &format!("interface={TUN_NAME}"),
                "metric=1",
                "store=active",
            ],
        );
        let _ = run_hidden(
            "netsh",
            &[
                "interface",
                "ipv6",
                "add",
                "route",
                "8000::/1",
                &format!("interface={TUN_NAME}"),
                "metric=1",
                "store=active",
            ],
        );
    }

    // 8. Immediately flush DNS cache so Windows & browsers switch to ProxyDeskTUN DNS at t=0.
    flush_dns_cache_sync();
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn configure_tun_routes_sync(
    _server_ips: &[String],
    _physical: Option<&PhysicalRoute>,
    _tun_mtu: u16,
    _remote_dns: &str,
    _enable_ipv6: bool,
) -> Result<(), String> {
    Err("TUN mode is only supported on Windows.".to_string())
}

#[cfg(windows)]
pub(crate) fn finalize_xray_tun_sync(
    server_ips: &[String],
    physical: Option<&PhysicalRoute>,
) -> Result<(), String> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpInterfaceEntry, InitializeIpInterfaceEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let luid = find_tun_luid()
        .ok_or_else(|| format!("Virtual adapter {TUN_NAME} was not found."))?;

    // Raise interface priority cleanly without touching Xray's own gateway IP or routes.
    unsafe {
        let mut if_row = MIB_IPINTERFACE_ROW::default();
        InitializeIpInterfaceEntry(&mut if_row);
        if_row.Family = AF_INET;
        if_row.InterfaceLuid = luid;
        if GetIpInterfaceEntry(&mut if_row) == NO_ERROR {
            if_row.UseAutomaticMetric = false;
            if_row.Metric = 1;
            if_row.DadTransmits = 0;
            if_row.SitePrefixLength = 0;
            let _ = SetIpInterfaceEntry(&mut if_row);
        }
    }

    // Add explicit /32 bypass routes on the physical interface as extra loop protection.
    if let Some(pr) = physical {
        let phys_luid = pr.if_luid.map(|v| NET_LUID_LH { Value: v });
        for ip_str in server_ips {
            let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
                continue;
            };
            if ip.is_loopback() {
                continue;
            }
            let added = phys_luid
                .map(|pl| add_route_native(pl, ip.octets(), 32, pr.gateway_octets, 1).is_ok())
                .unwrap_or(false);
            if !added {
                let _ = run_hidden(
                    "route",
                    &[
                        "add",
                        ip_str,
                        "mask",
                        "255.255.255.255",
                        &pr.gateway,
                        "metric",
                        "1",
                    ],
                );
            }
        }
    }

    flush_dns_cache_sync();
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn finalize_xray_tun_sync(
    _server_ips: &[String],
    _physical: Option<&PhysicalRoute>,
) -> Result<(), String> {
    Err("TUN mode is only supported on Windows.".to_string())
}

#[cfg(windows)]
pub(crate) fn wait_for_tun_adapter_removed(max_wait_ms: u64) {
    let start = Instant::now();
    while start.elapsed().as_millis() < max_wait_ms as u128 {
        if find_tun_luid().is_none() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(not(windows))]
pub(crate) fn wait_for_tun_adapter_removed(_max_wait_ms: u64) {}

#[cfg(windows)]
pub(crate) fn remove_tun_routes_sync(server_ips: &[String]) {
    let tun_luid_val = find_tun_luid().map(|l| unsafe { l.Value });
    delete_conflicting_tun_routes_native(tun_luid_val, server_ips);
    let _ = run_hidden("route", &["delete", "0.0.0.0", "mask", "128.0.0.0"]);
    let _ = run_hidden("route", &["delete", "128.0.0.0", "mask", "128.0.0.0"]);
    let _ = run_hidden(
        "route",
        &["delete", "0.0.0.0", "mask", "0.0.0.0", TUN_GATEWAY_IP],
    );
    let _ = run_hidden(
        "netsh",
        &[
            "interface",
            "ipv6",
            "delete",
            "route",
            "::/1",
            &format!("interface={TUN_NAME}"),
            "store=active",
        ],
    );
    let _ = run_hidden(
        "netsh",
        &[
            "interface",
            "ipv6",
            "delete",
            "route",
            "8000::/1",
            &format!("interface={TUN_NAME}"),
            "store=active",
        ],
    );
    for ip in server_ips {
        let _ = run_hidden("route", &["delete", ip]);
    }
    flush_dns_cache_sync();
}

#[cfg(not(windows))]
pub(crate) fn remove_tun_routes_sync(_server_ips: &[String]) {}

// ---------------------------------------------------------------------------
// Windows Startup (Task Scheduler for Elevated App) & Core/Geo Assets
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub fn apply_auto_start_sync(enabled: bool) -> Result<(), String> {
    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("Executable path not found: {e}"))?;
        let tr = format!("\"{}\"", exe.display());
        let ok = run_hidden(
            "schtasks",
            &[
                "/Create",
                "/TN",
                "ProxyDeskAutoStart",
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/TR",
                &tr,
                "/F",
            ],
        );
        if ok {
            Ok(())
        } else {
            Err("Failed to register auto-start in Windows Task Scheduler.".to_string())
        }
    } else {
        let _ = run_hidden("schtasks", &["/Delete", "/TN", "ProxyDeskAutoStart", "/F"]);
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn apply_auto_start_sync(_enabled: bool) -> Result<(), String> {
    Ok(())
}


#[cfg(windows)]
pub(crate) fn read_tun_adapter_bytes_sync() -> Option<(u64, u64)> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let alias = to_wide_null(TUN_NAME);
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) != NO_ERROR {
            return None;
        }
        let mut row = MIB_IF_ROW2 {
            InterfaceLuid: luid,
            ..Default::default()
        };
        if GetIfEntry2(&mut row) == NO_ERROR {
            return Some((row.InOctets, row.OutOctets));
        }
    }
    None
}

#[cfg(not(windows))]
pub(crate) fn read_tun_adapter_bytes_sync() -> Option<(u64, u64)> {
    None
}

// ---------------------------------------------------------------------------
// Async counting TCP relay (zero-overhead real throughput)
// ---------------------------------------------------------------------------

async fn relay_stream(client: AsyncTcpStream, target_port: u16, traffic: Arc<TrafficCounters>) {
    let Ok(upstream) = AsyncTcpStream::connect(("127.0.0.1", target_port)).await else {
        return;
    };
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);

    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();

    let tx_counters = traffic.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    tx_counters.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if uw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = uw.shutdown().await;
    });

    let rx_counters = traffic;
    let down_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match ur.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    rx_counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    });

    let _ = tokio::join!(up_task, down_task);
}

pub(crate) async fn spawn_relay(
    listen_ip: &str,
    listen_port: u16,
    upstream_port: u16,
    traffic: Arc<TrafficCounters>,
) -> Result<JoinHandle<()>, String> {
    let listener = AsyncTcpListener::bind((listen_ip, listen_port))
        .await
        .map_err(|e| format!("Local port {listen_port} is unavailable: {e}"))?;

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((sock, _)) => {
                    let t = traffic.clone();
                    tokio::spawn(relay_stream(sock, upstream_port, t));
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });
    Ok(handle)
}

