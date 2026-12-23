use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use super::config::{gen_id, resolve_app_dir, CoreAssetInfo};
use super::network::run_hidden;
use super::{connect_vpn_inner, disconnect_vpn_inner, AppState, CACHED_VERSIONS, CREATE_NO_WINDOW};
pub fn resolve_asset_dir(core_path: &Path) -> PathBuf {
    if let Some(dir) = core_path.parent() {
        if !dir.as_os_str().is_empty() && dir.exists() {
            return dir.to_path_buf();
        }
    }
    let dir = resolve_app_dir().join("assets");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub(crate) fn probe_binary_version(bin: &Path, arg: &str) -> String {
    if !bin.exists() {
        return "Not found".to_string();
    }
    let mut cmd = std::process::Command::new(bin);
    cmd.arg(arg).stdin(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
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
                    .unwrap_or("Unknown")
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
        Err(_) => "Unknown".to_string(),
    }
}

fn clear_cached_versions() {
    if let Some(m) = CACHED_VERSIONS.get() {
        *m.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
    tun_path: Option<&Path>,
    singbox_path: Option<&Path>,
) -> CoreAssetInfo {
    let cache = CACHED_VERSIONS.get_or_init(|| std::sync::Mutex::new(None));
    let (xray_ver, tun_ver, sb_ver) = {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref v) = *guard {
            v.clone()
        } else {
            let xv = probe_binary_version(core_path, "version");
            let tv = tun_path
                .map(|p| probe_binary_version(p, "-v"))
                .unwrap_or_else(|| "Not found".to_string());
            let sv = singbox_path
                .map(|p| probe_binary_version(p, "version"))
                .unwrap_or_else(|| "Not found".to_string());
            *guard = Some((xv.clone(), tv.clone(), sv.clone()));
            (xv, tv, sv)
        }
    };

    let asset_dir = resolve_asset_dir(core_path);
    let (geoip_exists, geoip_size, geoip_updated) = file_meta_info(&asset_dir.join("geoip.dat"));
    let (geosite_exists, geosite_size, geosite_updated) =
        file_meta_info(&asset_dir.join("geosite.dat"));

    CoreAssetInfo {
        xray_version: xray_ver,
        tun_version: tun_ver,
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
        .user_agent("ProxyDesk/2.0");
    if use_proxy {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
            .map_err(|e| format!("Failed to configure download proxy: {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("Failed to create download client: {e}"))
}

pub async fn update_geo_files(
    state: &AppState,
    source: &str,
    use_proxy: bool,
) -> Result<CoreAssetInfo, String> {
    let (vpn_connected, socks_port) = {
        let mgr = state.vpn.lock().await;
        (mgr.status.connected, mgr.status.socks_port)
    };
    let via_proxy = use_proxy && vpn_connected;
    let client = build_updater_client(via_proxy, socks_port)?;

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

    let asset_dir = resolve_asset_dir(&state.core_path);
    let _ = tokio::fs::create_dir_all(&asset_dir).await;

    for (name, url) in [("geoip.dat", geoip_url), ("geosite.dat", geosite_url)] {
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("Failed to download {name}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Server returned {} for {name}.", resp.status()));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed to read {name}: {e}"))?;
        if bytes.len() < 50_000 {
            return Err(format!("Downloaded {name} is invalid (unexpected size)."));
        }
        let dest = asset_dir.join(name);
        let tmp = asset_dir.join(format!("{name}.tmp"));
        tokio::fs::write(&tmp, &bytes)
            .await
            .map_err(|e| format!("Failed to save {name}: {e}"))?;
        if tokio::fs::rename(&tmp, &dest).await.is_err() {
            tokio::fs::write(&dest, &bytes)
                .await
                .map_err(|e| format!("Failed to replace {name}: {e}"))?;
            let _ = tokio::fs::remove_file(&tmp).await;
        }
    }

    let core_path = state.core_path.clone();
    let tun_path = state.tun_path.clone();
    let singbox_path = state.singbox_path.clone();
    let info = tokio::task::spawn_blocking(move || {
        get_core_asset_info(&core_path, tun_path.as_deref(), singbox_path.as_deref())
    })
        .await
        .map_err(|e| format!("Failed to read core info: {e}"))?;
    Ok(info)
}

pub async fn update_xray_core(
    state: &AppState,
    use_proxy: bool,
) -> Result<(String, CoreAssetInfo), String> {
    if !cfg!(windows) {
        return Err("Automatic core updates are only available on Windows.".to_string());
    }

    let (vpn_connected, socks_port, active_server_id, active_mode) = {
        let mgr = state.vpn.lock().await;
        (
            mgr.status.connected,
            mgr.status.socks_port,
            mgr.status.server_id.clone(),
            mgr.status.mode.clone(),
        )
    };
    let via_proxy = use_proxy && vpn_connected;
    let client = build_updater_client(via_proxy, socks_port)?;

    let release: Value = client
        .get("https://api.github.com/repos/XTLS/Xray-core/releases/latest")
        .send()
        .await
        .map_err(|e| format!("Failed to check latest Xray release: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Failed to parse release metadata: {e}"))?;

    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("latest")
        .to_string();

    let download_url = release
        .get("assets")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter().find_map(|a| {
                let name = a.get("name")?.as_str()?;
                if name.eq_ignore_ascii_case("Xray-windows-64.zip") {
                    a.get("browser_download_url")?.as_str().map(String::from)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| "Xray-windows-64.zip was not found in the latest release.".to_string())?;

    let resp = client
        .get(&download_url)
        .send()
        .await
        .map_err(|e| format!("Failed to download Xray core: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Core download failed with status {}.", resp.status()));
    }
    let zip_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed to read Xray archive: {e}"))?;
    if zip_bytes.len() < 1_000_000 {
        return Err("Downloaded Xray archive is invalid.".to_string());
    }

    let tmp_dir = std::env::temp_dir().join(gen_id("pd_xray_upd"));
    let zip_path = tmp_dir.join("xray.zip");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| format!("Failed to create temp folder: {e}"))?;
    tokio::fs::write(&zip_path, &zip_bytes)
        .await
        .map_err(|e| format!("Failed to write temp file: {e}"))?;

    let extract_dir = tmp_dir.clone();
    let zip_for_extract = zip_path.clone();
    let extracted_exe = tokio::task::spawn_blocking(move || -> Result<PathBuf, String> {
        #[cfg(windows)]
        let ok = {
            let tar_ok = run_hidden(
                "tar.exe",
                &[
                    "-xf",
                    zip_for_extract.to_str().unwrap_or(""),
                    "-C",
                    extract_dir.to_str().unwrap_or(""),
                    "xray.exe",
                ],
            );
            if tar_ok {
                true
            } else {
                let ps_script = format!(
                    "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                    zip_for_extract.to_string_lossy().replace('\'', "''"),
                    extract_dir.to_string_lossy().replace('\'', "''")
                );
                run_hidden(
                    "powershell",
                    &["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_script],
                )
            }
        };
        #[cfg(not(windows))]
        let ok = false;
        let exe_path = extract_dir.join("xray.exe");
        if !ok || !exe_path.exists() {
            return Err("Failed to extract xray.exe from archive.".to_string());
        }
        let ver = probe_binary_version(&exe_path, "version");
        if !ver.to_ascii_lowercase().contains("xray") {
            return Err("Extracted Xray binary is invalid.".to_string());
        }
        Ok(exe_path)
    })
    .await
    .map_err(|e| format!("Extraction failed: {e}"))??;

    // Disconnect active VPN so pd-core.exe is unlocked before replacement.
    let prev_server = if vpn_connected {
        let srv = if let Some(ref sid) = active_server_id {
            state
                .store
                .lock()
                .await
                .servers
                .iter()
                .find(|s| s.id == *sid)
                .cloned()
        } else {
            None
        };
        let _ = disconnect_vpn_inner(state).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        srv
    } else {
        None
    };

    let target_path = state.core_path.clone();
    let replace_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        if let Some(parent) = target_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let backup = target_path.with_extension("exe.bak");
        if target_path.exists() {
            let _ = std::fs::remove_file(&backup);
            std::fs::rename(&target_path, &backup)
                .map_err(|e| format!("Core file is locked and could not be replaced: {e}"))?;
        }
        if let Err(e) = std::fs::copy(&extracted_exe, &target_path) {
            if backup.exists() {
                let _ = std::fs::rename(&backup, &target_path);
            }
            return Err(format!("Failed to copy new core binary: {e}"));
        }
        let _ = std::fs::remove_file(&backup);
        clear_cached_versions();
        Ok(())
    })
    .await
    .map_err(|e| format!("Replace error: {e}"))?;

    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    replace_res?;

    if let Some(srv) = prev_server {
        let _ = connect_vpn_inner(state, &srv, Some(&active_mode)).await;
    }

    let core_path = state.core_path.clone();
    let tun_path = state.tun_path.clone();
    let singbox_path = state.singbox_path.clone();
    let info = tokio::task::spawn_blocking(move || {
        get_core_asset_info(&core_path, tun_path.as_deref(), singbox_path.as_deref())
    })
    .await
    .map_err(|e| format!("Failed to read core info: {e}"))?;
    Ok((tag, info))
}

pub async fn update_singbox_core(
    state: &AppState,
    use_proxy: bool,
) -> Result<(String, CoreAssetInfo), String> {
    let (vpn_connected, socks_port, active_server_id, active_mode) = {
        let mgr = state.vpn.lock().await;
        (
            mgr.status.connected,
            mgr.status.socks_port,
            mgr.status.server_id.clone(),
            mgr.status.mode.clone(),
        )
    };
    let effective_proxy = use_proxy && vpn_connected;
    let client = build_updater_client(effective_proxy, socks_port)?;

    let release: Value = client
        .get("https://api.github.com/repos/SagerNet/sing-box/releases/latest")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Failed to fetch sing-box release info: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub API error: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Failed to parse release JSON: {e}"))?;

    let tag = release["tag_name"].as_str().unwrap_or("latest").to_string();
    let dl_url = release["assets"]
        .as_array()
        .and_then(|arr| {
            arr.iter().find_map(|a| {
                let name = a["name"].as_str()?;
                if name.ends_with("windows-amd64.zip") && !name.contains("legacy") {
                    a["browser_download_url"].as_str().map(String::from)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| "Windows amd64 zip asset was not found in latest sing-box release.".to_string())?;

    let zip_bytes = client
        .get(&dl_url)
        .send()
        .await
        .map_err(|e| format!("Failed to download sing-box: {e}"))?
        .error_for_status()
        .map_err(|e| format!("sing-box download HTTP error: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("Failed to read sing-box archive: {e}"))?;

    if zip_bytes.len() < 1_000_000 {
        return Err("Downloaded sing-box archive is incomplete.".to_string());
    }

    let tmp_dir = std::env::temp_dir().join(gen_id("pd_sb_upd"));
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| format!("Failed to create temp folder: {e}"))?;
    let zip_path = tmp_dir.join("sing-box.zip");
    tokio::fs::write(&zip_path, &zip_bytes)
        .await
        .map_err(|e| format!("Failed to save archive: {e}"))?;

    let extract_dir = tmp_dir.join("extracted");
    let extract_dir_clone = extract_dir.clone();
    let zip_path_clone = zip_path.clone();
    let extracted_exe = tokio::task::spawn_blocking(move || -> Result<PathBuf, String> {
        let _ = std::fs::create_dir_all(&extract_dir_clone);
        let zip_s = zip_path_clone.to_string_lossy().to_string();
        let out_s = extract_dir_clone.to_string_lossy().to_string();
        let ok = run_hidden("tar", &["-xf", &zip_s, "-C", &out_s]);
        if !ok {
            let ps = format!(
                "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                zip_s.replace('\'', "''"),
                out_s.replace('\'', "''")
            );
            run_hidden("powershell", &["-NoProfile", "-Command", &ps]);
        }
        // sing-box zip contains a nested directory sing-box-X.Y.Z-windows-amd64/sing-box.exe
        fn find_exe(dir: &Path) -> Option<PathBuf> {
            for entry in std::fs::read_dir(dir).ok()?.flatten() {
                let p = entry.path();
                if p.is_file() && p.file_name().and_then(|n| n.to_str()) == Some("sing-box.exe") {
                    return Some(p);
                }
                if p.is_dir() {
                    if let Some(found) = find_exe(&p) {
                        return Some(found);
                    }
                }
            }
            None
        }
        find_exe(&extract_dir_clone)
            .ok_or_else(|| "sing-box.exe was not found in the downloaded archive.".to_string())
    })
    .await
    .map_err(|e| format!("Extract error: {e}"))??;

    let prev_server = if vpn_connected {
        let data = state.store.lock().await;
        active_server_id
            .as_deref()
            .and_then(|id| data.servers.iter().find(|s| s.id == id).cloned())
    } else {
        None
    };

    if vpn_connected && active_mode == "singbox_tun" {
        let _ = disconnect_vpn_inner(state).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let target_path = state
        .singbox_path
        .clone()
        .unwrap_or_else(|| resolve_asset_dir(&state.core_path).join("pd-singbox.exe"));

    let replace_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        if let Some(parent) = target_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let backup = target_path.with_extension("exe.bak");
        if target_path.exists() {
            let _ = std::fs::remove_file(&backup);
            std::fs::rename(&target_path, &backup)
                .map_err(|e| format!("sing-box file is locked and could not be replaced: {e}"))?;
        }
        if let Err(e) = std::fs::copy(&extracted_exe, &target_path) {
            if backup.exists() {
                let _ = std::fs::rename(&backup, &target_path);
            }
            return Err(format!("Failed to copy new sing-box binary: {e}"));
        }
        let _ = std::fs::remove_file(&backup);
        clear_cached_versions();
        Ok(())
    })
    .await
    .map_err(|e| format!("Replace error: {e}"))?;

    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    replace_res?;

    if let Some(srv) = prev_server {
        if active_mode == "singbox_tun" {
            let _ = connect_vpn_inner(state, &srv, Some(&active_mode)).await;
        }
    }

    let core_path = state.core_path.clone();
    let tun_path = state.tun_path.clone();
    let singbox_path = state.singbox_path.clone();
    let info = tokio::task::spawn_blocking(move || {
        get_core_asset_info(&core_path, tun_path.as_deref(), singbox_path.as_deref())
    })
    .await
    .map_err(|e| format!("Failed to read core info: {e}"))?;
    Ok((tag, info))
}

