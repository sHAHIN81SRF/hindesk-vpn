use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, UNIX_EPOCH};

use super::config::{gen_id, CoreAssetInfo};
use super::{AppState, CACHED_VERSIONS};

pub(crate) fn probe_binary_version(bin: &Path, arg: &str) -> String {
    if !bin.exists() {
        return "Not bundled".to_string();
    }
    let mut cmd = std::process::Command::new(bin);
    cmd.arg(arg).stdin(Stdio::null());
    match cmd.output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let first = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("");
            if first.is_empty() {
                let err = String::from_utf8_lossy(&out.stderr);
                err.lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .unwrap_or("Installed")
                    .to_string()
            } else {
                first
                    .split('(')
                    .next()
                    .unwrap_or(first)
                    .trim()
                    .to_string()
            }
        }
        Err(_) => "Installed".to_string(),
    }
}

fn file_meta_info(path: &Path) -> (bool, u64, Option<u64>) {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {
            let modified = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            (true, m.len(), modified)
        }
        _ => (false, 0, None),
    }
}

pub fn get_core_asset_info(
    core_path: &Path,
    singbox_path: Option<&Path>,
    asset_dir: &Path,
) -> CoreAssetInfo {
    let cache = CACHED_VERSIONS.get_or_init(|| std::sync::Mutex::new(None));
    let (xray_ver, sb_ver) = {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref v) = *guard {
            v.clone()
        } else {
            let xv = probe_binary_version(core_path, "version");
            let sv = singbox_path
                .map(|p| probe_binary_version(p, "version"))
                .unwrap_or_else(|| "Not bundled".to_string());
            *guard = Some((xv.clone(), sv.clone()));
            (xv, sv)
        }
    };

    let (geoip_exists, geoip_size, geoip_updated) = file_meta_info(&asset_dir.join("geoip.dat"));
    let (geosite_exists, geosite_size, geosite_updated) =
        file_meta_info(&asset_dir.join("geosite.dat"));

    CoreAssetInfo {
        xray_version: xray_ver,
        tun_version: "Android VpnService + hev-socks5-tunnel".to_string(),
        singbox_version: sb_ver,
        geoip_exists,
        geoip_size,
        geoip_updated,
        geosite_exists,
        geosite_size,
        geosite_updated,
    }
}

fn build_updater_client(use_proxy: bool, socks_port: u16) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent("SHINDESK-VPN-Android/2.0");
    if use_proxy {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
            .map_err(|e| format!("Invalid local proxy configuration: {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("Failed to initialize updater HTTP client: {e}"))
}

async fn download_to_file(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    min_bytes: u64,
) -> Result<u64, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Server returned HTTP {}", resp.status().as_u16()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed to read download body: {e}"))?;
    if (bytes.len() as u64) < min_bytes {
        return Err("Downloaded file is smaller than expected (corrupted or blocked).".to_string());
    }
    let tmp = dest.with_extension(format!("tmp.{}", gen_id("dl")));
    tokio::fs::write(&tmp, &bytes)
        .await
        .map_err(|e| format!("Failed to write file: {e}"))?;
    if tokio::fs::rename(&tmp, dest).await.is_err() {
        tokio::fs::write(dest, &bytes)
            .await
            .map_err(|e| format!("Failed to save file: {e}"))?;
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    Ok(bytes.len() as u64)
}

pub async fn update_geo_files(
    state: &AppState,
    source: &str,
    use_proxy: bool,
) -> Result<CoreAssetInfo, String> {
    let (connected, socks_port) = {
        let mgr = state.vpn.lock().await;
        (mgr.status.connected, mgr.status.socks_port)
    };
    let client = build_updater_client(use_proxy && connected, socks_port)?;
    let _ = tokio::fs::create_dir_all(&state.asset_dir).await;

    let (geoip_url, geosite_url) = if source == "loyalsoldier" {
        (
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
        )
    } else {
        (
            "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat",
            "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat",
        )
    };

    state.push_log(format!("Updating GeoIP & GeoSite ({source})..."));
    download_to_file(&client, geoip_url, &state.asset_dir.join("geoip.dat"), 50_000).await?;
    download_to_file(
        &client,
        geosite_url,
        &state.asset_dir.join("geosite.dat"),
        50_000,
    )
    .await?;

    state.push_log("GeoIP & GeoSite updated successfully.");
    Ok(get_core_asset_info(
        &state.core_path,
        state.singbox_path.as_deref(),
        &state.asset_dir,
    ))
}
