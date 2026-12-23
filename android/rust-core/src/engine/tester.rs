use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::net::TcpStream as AsyncTcpStream;
use tokio::process::{Child, Command};

use super::config::{gen_id, now_secs, AppSettings, ServerItem};
use super::network::{reserve_free_port, TempFileGuard};
use super::parser::{
    apply_fragment_if_enabled, apply_outbound_interface, build_fragment_outbound,
    is_singbox_only_protocol, parse_uri,
};
use super::singbox::build_singbox_config;
use super::updater::get_core_asset_info;
use super::{AppState, BG_DNS_SERVERS, BG_PING_URL, BG_TEST_TIMEOUT_SEC, CREATE_NO_WINDOW};
// ---------------------------------------------------------------------------
// Warm Real-Delay Ping & Gemini Check
// ---------------------------------------------------------------------------

pub(crate) async fn wait_for_port_or_exit(child: &mut Child, port: u16, max_wait_ms: u64) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let start = Instant::now();
    while start.elapsed().as_millis() < max_wait_ms as u128 {
        if let Ok(Some(_)) = child.try_wait() {
            return false;
        }
        if matches!(
            tokio::time::timeout(Duration::from_millis(80), AsyncTcpStream::connect(addr)).await,
            Ok(Ok(_))
        ) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    false
}

async fn fetch_country(client: &reqwest::Client) -> Option<String> {
    let resp = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    let text = resp.text().await.ok()?;
    for line in text.lines() {
        if let Some(code) = line.strip_prefix("loc=") {
            let trimmed = code.trim();
            if trimmed.len() == 2 && trimmed != "XX" {
                return Some(trimmed.to_uppercase());
            }
        }
    }
    None
}

async fn check_gemini(client: &reqwest::Client) -> String {
    match client.get("https://gemini.google.com/").send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let final_url = resp.url().to_string().to_lowercase();
            let body = resp.text().await.unwrap_or_default().to_lowercase();

            if status == 200
                && !final_url.contains("sorry/index")
                && !body.contains("unsupported country")
                && !body.contains("not available in your country")
                && !body.contains("isn't available in your country")
                && !body.contains("isn't currently supported")
            {
                "OK".to_string()
            } else if status == 429 || final_url.contains("sorry/index") {
                "429".to_string()
            } else {
                "BLOCK".to_string()
            }
        }
        Err(_) => "TIMEOUT".to_string(),
    }
}

fn xray_version_tuple(core_path: &Path, asset_dir: &Path) -> Option<(u32, u32, u32)> {
    let info = get_core_asset_info(core_path, None, asset_dir);
    let ver = info.xray_version;
    let tok = ver.split_whitespace().nth(1)?;
    let mut parts = tok.split('.').map(|s| s.parse::<u32>().ok());
    Some((parts.next()??, parts.next()??, parts.next().flatten().unwrap_or(0)))
}

pub(crate) fn adapt_outbound_for_xray(outbound: &mut Value, core_path: &Path, asset_dir: &Path) {
    // Xray 26.12+ removed "allowInsecure": true; omit it when running on 26.12+.
    if let Some((maj, min, _)) = xray_version_tuple(core_path, asset_dir) {
        if maj > 26 || (maj == 26 && min >= 12) {
            if let Some(tls) = outbound
                .get_mut("streamSettings")
                .and_then(|s| s.get_mut("tlsSettings"))
                .and_then(|t| t.as_object_mut())
            {
                if tls.get("allowInsecure").and_then(|v| v.as_bool()) == Some(true) {
                    tls.remove("allowInsecure");
                }
            }
        }
    }
}

async fn measure_ping_via_client(client: &reqwest::Client, ping_url: &str) -> Option<u64> {
    let t0 = Instant::now();
    let resp = client
        .get(ping_url)
        .timeout(Duration::from_secs(BG_TEST_TIMEOUT_SEC))
        .send()
        .await
        .ok()?;
    let first_ms = t0.elapsed().as_millis().max(1) as u64;
    let _ = resp.bytes().await;

    // Try a warm keep-alive 2nd request for true 1-RTT latency; fall back to 1st if server closed it.
    let t1 = Instant::now();
    match client
        .get(ping_url)
        .timeout(Duration::from_secs(BG_TEST_TIMEOUT_SEC))
        .send()
        .await
    {
        Ok(r2) => {
            let warm_ms = t1.elapsed().as_millis().max(1) as u64;
            let _ = r2.bytes().await;
            Some(warm_ms)
        }
        Err(_) => Some(first_ms),
    }
}

pub async fn ping_active_vpn(
    state: &AppState,
    settings: &AppSettings,
) -> Result<(String, Option<u64>), String> {
    let (connected, server_id, socks_port) = {
        let mgr = state.vpn.lock().await;
        (
            mgr.status.connected,
            mgr.status.server_id.clone(),
            mgr.status.socks_port,
        )
    };
    if !connected {
        return Err("Not connected.".to_string());
    }
    let Some(sid) = server_id else {
        return Err("No active server.".to_string());
    };
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
        .map_err(|e| format!("Proxy error: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .pool_max_idle_per_host(1)
        .tcp_nodelay(true)
        .timeout(Duration::from_secs(BG_TEST_TIMEOUT_SEC))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .build()
        .map_err(|e| format!("Client error: {e}"))?;
    let ping_url = if settings.test_url.starts_with("http://")
        || settings.test_url.starts_with("https://")
    {
        settings.test_url.as_str()
    } else {
        BG_PING_URL
    };
    let ping_ms = measure_ping_via_client(&client, ping_url).await;
    {
        let mut mgr = state.vpn.lock().await;
        if mgr.status.server_id.as_deref() == Some(sid.as_str()) {
            mgr.status.ping_ms = ping_ms;
        }
    }
    Ok((sid, ping_ms))
}

pub async fn run_server_test(
    state: &AppState,
    item: ServerItem,
    settings: &AppSettings,
    ping_only: bool,
) -> ServerItem {
    let mut updated = item.clone();
    updated.tested_at = Some(now_secs());

    let ping_url = if settings.test_url.starts_with("http://")
        || settings.test_url.starts_with("https://")
    {
        settings.test_url.as_str()
    } else {
        BG_PING_URL
    };

    // Snapshot active VPN state so we can test accurately even while Proxy or TUN is ON.
    let (active_match_port, active_tun, phys_iface, phys_gw) = {
        let mgr = state.vpn.lock().await;
        let is_active = mgr.status.connected && mgr.status.server_id.as_deref() == Some(item.id.as_str());
        (
            if is_active { Some(mgr.status.socks_port) } else { None },
            mgr.status.connected && mgr.status.tunnel_active,
            mgr.physical_iface.clone(),
            mgr.physical_gateway.clone(),
        )
    };

    // Fast path: if testing the currently connected server, probe straight through its active SOCKS5 port.
    if let Some(active_socks) = active_match_port {
        if let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{active_socks}")) {
            if let Ok(client) = reqwest::Client::builder()
                .proxy(proxy)
                .pool_max_idle_per_host(1)
                .tcp_nodelay(true)
                .timeout(Duration::from_secs(BG_TEST_TIMEOUT_SEC))
                .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
                .build()
            {
                let ping_ms = measure_ping_via_client(&client, ping_url).await;
                updated.ping_ms = ping_ms;
                if ping_ms.is_some() {
                    if !ping_only {
                        let (country, gemini) =
                            tokio::join!(fetch_country(&client), check_gemini(&client));
                        updated.country = country;
                        updated.gemini = gemini;
                    } else if matches!(
                        updated.gemini.as_str(),
                        "DOWN" | "FAIL" | "TIMEOUT" | "ERR" | "NO_CORE"
                    ) {
                        updated.gemini.clear();
                    }
                } else {
                    if !ping_only {
                        updated.country = None;
                    }
                    updated.gemini = "DOWN".to_string();
                }
                return updated;
            }
        }
    }

    let Some((proto, _, mut outbound)) = parse_uri(&item.uri) else {
        updated.ping_ms = None;
        updated.country = None;
        updated.gemini = "ERR".to_string();
        return updated;
    };

    let use_sb = is_singbox_only_protocol(proto);
    if use_sb && state.singbox_path.is_none() {
        updated.ping_ms = None;
        updated.country = None;
        updated.gemini = "NO_CORE".to_string();
        return updated;
    }
    if !use_sb && !state.core_path.exists() {
        updated.ping_ms = None;
        updated.country = None;
        updated.gemini = "NO_CORE".to_string();
        return updated;
    }

    // Bind test outbound to physical interface when a TUN tunnel is active to avoid routing loops.
    let bypass_iface = if active_tun {
        phys_iface.as_deref()
    } else {
        None
    };

    let port_guard = reserve_free_port(settings.socks_port, settings.http_port);
    let port = port_guard.port();
    let cfg = if use_sb {
        let Ok((sb_cfg, _)) =
            build_singbox_config(&item.uri, settings, port, phys_gw.as_deref(), false)
        else {
            updated.ping_ms = None;
            updated.country = None;
            updated.gemini = "ERR".to_string();
            return updated;
        };
        sb_cfg
    } else {
        outbound["tag"] = json!("proxy");
        adapt_outbound_for_xray(&mut outbound, &state.core_path, &state.asset_dir);
        let needs_fragment = apply_fragment_if_enabled(&mut outbound, settings.fragment_enabled);
        if !needs_fragment {
            apply_outbound_interface(&mut outbound, bypass_iface);
        }

        let mut outbounds = vec![outbound];
        if needs_fragment {
            outbounds.push(build_fragment_outbound(
                bypass_iface,
                &settings.fragment_length,
                &settings.fragment_interval,
            ));
        }

        if bypass_iface.is_some() {
            let mut direct_out = json!({ "tag": "direct", "protocol": "freedom" });
            apply_outbound_interface(&mut direct_out, bypass_iface);
            outbounds.push(direct_out);
            let mut dns_list: Vec<String> = Vec::new();
            if let Some(ref gw) = phys_gw {
                if gw.parse::<IpAddr>().is_ok() {
                    dns_list.push(gw.clone());
                }
            }
            for s in BG_DNS_SERVERS {
                if !dns_list.iter().any(|x| x == s) {
                    dns_list.push((*s).to_string());
                }
            }
            json!({
                "log": { "loglevel": "none" },
                "dns": {
                    "tag": "dns-internal",
                    "queryStrategy": if settings.enable_ipv6 { "UseIP" } else { "UseIPv4" },
                    "servers": dns_list
                },
                "inbounds": [{
                    "port": port,
                    "listen": "127.0.0.1",
                    "protocol": "socks",
                    "settings": { "auth": "noauth", "udp": true }
                }],
                "outbounds": outbounds,
                "routing": {
                    "domainStrategy": "AsIs",
                    "rules": [{
                        "type": "field",
                        "inboundTag": ["dns-internal"],
                        "outboundTag": "direct"
                    }]
                }
            })
        } else {
            json!({
                "log": { "loglevel": "none" },
                "inbounds": [{
                    "port": port,
                    "listen": "127.0.0.1",
                    "protocol": "socks",
                    "settings": { "auth": "noauth", "udp": true }
                }],
                "outbounds": outbounds
            })
        }
    };

    let tmp_path = state.cache_dir.join(format!("{}.json", gen_id("pd_test")));
    if tokio::fs::write(&tmp_path, cfg.to_string()).await.is_err() {
        updated.ping_ms = None;
        updated.gemini = "ERR".to_string();
        return updated;
    }
    let _guard = TempFileGuard(tmp_path.clone());

    let bin_path = if use_sb {
        state.singbox_path.as_ref().unwrap()
    } else {
        &state.core_path
    };
    let mut cmd = Command::new(bin_path);
    cmd.args(["run", "-c", tmp_path.to_str().unwrap_or("")])
        .env("XRAY_LOCATION_ASSET", &state.asset_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => {
            if let Some(pid) = c.id() {
                state.cleanup.attach_child_pid(pid);
            }
            c
        }
        Err(_) => {
            updated.ping_ms = None;
            updated.gemini = "NO_CORE".to_string();
            return updated;
        }
    };

    if !wait_for_port_or_exit(&mut child, port, 2500).await {
        let _ = child.kill().await;
        updated.ping_ms = None;
        updated.country = None;
        updated.gemini = "FAIL".to_string();
        return updated;
    }

    let proxy = match reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")) {
        Ok(p) => p,
        Err(_) => {
            let _ = child.kill().await;
            updated.ping_ms = None;
            updated.gemini = "ERR".to_string();
            return updated;
        }
    };

    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .pool_max_idle_per_host(1)
        .tcp_nodelay(true)
        .timeout(Duration::from_secs(BG_TEST_TIMEOUT_SEC))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            let _ = child.kill().await;
            updated.ping_ms = None;
            updated.gemini = "ERR".to_string();
            return updated;
        }
    };

    let ping_ms = measure_ping_via_client(&client, ping_url).await;

    updated.ping_ms = ping_ms;

    if ping_ms.is_some() {
        if !ping_only {
            let (country, gemini) = tokio::join!(fetch_country(&client), check_gemini(&client));
            updated.country = country;
            updated.gemini = gemini;
        } else if matches!(
            updated.gemini.as_str(),
            "DOWN" | "FAIL" | "TIMEOUT" | "ERR" | "NO_CORE"
        ) {
            updated.gemini.clear();
        }
    } else {
        if !ping_only {
            updated.country = None;
        }
        updated.gemini = "DOWN".to_string();
    }

    let _ = child.kill().await;
    updated
}

fn build_active_socks_client(socks_port: u16, timeout_secs: u64) -> Result<reqwest::Client, String> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
        .map_err(|e| format!("Proxy client error: {e}"))?;
    reqwest::Client::builder()
        .proxy(proxy)
        .tcp_nodelay(true)
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))
}

async fn probe_url_status(client: &reqwest::Client, url: &str, blocked_codes: &[u16]) -> String {
    match client.get(url).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if blocked_codes.contains(&code) {
                "Blocked".to_string()
            } else if code < 400 {
                "OK".to_string()
            } else {
                format!("HTTP {code}")
            }
        }
        Err(_) => "Fail".to_string(),
    }
}

/// Checks Exit IP / Country / ISP and service unlock status (Gemini, ChatGPT, Claude, YouTube, Netflix)
/// through the currently connected VPN tunnel.
pub async fn check_active_services(state: &AppState) -> Result<Value, String> {
    let (connected, socks_port) = {
        let mgr = state.vpn.lock().await;
        (mgr.status.connected, mgr.status.socks_port)
    };
    if !connected {
        return Err("Connect to a VPN server first.".to_string());
    }
    let client = build_active_socks_client(socks_port, 8)?;

    let ip_fut = async {
        match client.get("https://ipwho.is/").send().await {
            Ok(r) if r.status().is_success() => r.json::<Value>().await.ok(),
            _ => None,
        }
    };
    let gemini_fut = check_gemini(&client);
    let chatgpt_fut = probe_url_status(&client, "https://chatgpt.com/cdn-cgi/trace", &[403, 451]);
    let claude_fut = probe_url_status(&client, "https://claude.ai/", &[403, 451]);
    let youtube_fut = probe_url_status(&client, "https://www.youtube.com/generate_204", &[403, 451]);
    let netflix_fut = probe_url_status(&client, "https://www.netflix.com/title/80018499", &[403, 404, 451]);

    let (ip_info, gemini, chatgpt, claude, youtube, netflix) =
        tokio::join!(ip_fut, gemini_fut, chatgpt_fut, claude_fut, youtube_fut, netflix_fut);

    let exit_ip = ip_info
        .as_ref()
        .and_then(|v| v["ip"].as_str())
        .unwrap_or("Unknown")
        .to_string();
    let country = ip_info
        .as_ref()
        .and_then(|v| v["country"].as_str())
        .unwrap_or("Unknown")
        .to_string();
    let country_code = ip_info
        .as_ref()
        .and_then(|v| v["country_code"].as_str())
        .unwrap_or("")
        .to_string();
    let isp = ip_info
        .as_ref()
        .and_then(|v| v["connection"]["isp"].as_str())
        .unwrap_or("Unknown")
        .to_string();

    Ok(json!({
        "ip": exit_ip,
        "country": country,
        "country_code": country_code,
        "isp": isp,
        "services": {
            "gemini": gemini,
            "chatgpt": chatgpt,
            "claude": claude,
            "youtube": youtube,
            "netflix": netflix
        }
    }))
}

/// Runs a real download speedtest (5 MB chunk from Cloudflare) through the active VPN.
pub async fn run_active_speedtest(state: &AppState) -> Result<Value, String> {
    let (connected, socks_port) = {
        let mgr = state.vpn.lock().await;
        (mgr.status.connected, mgr.status.socks_port)
    };
    if !connected {
        return Err("Connect to a VPN server first.".to_string());
    }
    let client = build_active_socks_client(socks_port, 12)?;
    let url = "https://speed.cloudflare.com/__down?bytes=5000000";
    let start = Instant::now();
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Speedtest request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Speedtest endpoint returned HTTP {}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Speedtest download failed: {e}"))?;
    let elapsed_ms = start.elapsed().as_millis().max(1) as u64;
    let mbps = ((bytes.len() as f64) * 8.0) / ((elapsed_ms as f64) / 1000.0) / 1_000_000.0;

    Ok(json!({
        "bytes": bytes.len(),
        "elapsed_ms": elapsed_ms,
        "mbps": (mbps * 100.0).round() / 100.0
    }))
}

