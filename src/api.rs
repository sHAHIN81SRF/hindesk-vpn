use axum::{
    body::Bytes,
    extract::{Path, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use qrcode::{render::svg, QrCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tao::{event_loop::EventLoopProxy, window::Theme};
use url::Url;

use crate::engine::*;
use crate::AppEvent;

const UI_HTML: &str = include_str!("ui/index.html");
const UI_CSS: &str = include_str!("ui/styles.css");
const UI_JS: &str = include_str!("ui/app.js");
#[derive(Clone)]
pub struct ServerState {
    pub app: AppState,
    pub event_tx: EventLoopProxy<AppEvent>,
    pub api_token: Arc<String>,
    pub allowed_origin: Arc<String>,
}

pub fn theme_from_str(name: &str) -> Theme {
    if name == "dark" {
        Theme::Dark
    } else {
        Theme::Light
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn settings_require_reconnect(old: &AppSettings, new: &AppSettings) -> bool {
    old.connection_mode != new.connection_mode
        || old.routing_mode != new.routing_mode
        || old.bypass_iran != new.bypass_iran
        || old.block_ads != new.block_ads
        || old.block_quic != new.block_quic
        || old.allow_lan != new.allow_lan
        || old.enable_ipv6 != new.enable_ipv6
        || old.sniffing_enabled != new.sniffing_enabled
        || old.domain_strategy != new.domain_strategy
        || old.mux_enabled != new.mux_enabled
        || old.mux_concurrency != new.mux_concurrency
        || old.fragment_enabled != new.fragment_enabled
        || old.fragment_length != new.fragment_length
        || old.fragment_interval != new.fragment_interval
        || old.remote_dns != new.remote_dns
        || old.direct_dns != new.direct_dns
        || old.tun_mtu != new.tun_mtu
        || old.socks_port != new.socks_port
        || old.http_port != new.http_port
        || old.split_tunnel_mode != new.split_tunnel_mode
        || old.split_tunnel_apps != new.split_tunnel_apps
        || old.custom_direct_domains != new.custom_direct_domains
        || old.custom_proxy_domains != new.custom_proxy_domains
}

fn status_payload(state: &AppState, data: &AppData, vpn: &VpnStatus) -> Value {
    json!({
        "subscriptions": data.subscriptions,
        "servers": data.servers,
        "settings": data.settings,
        "vpn": vpn,
        "capabilities": {
            "core_found": state.core_path.exists(),
            "singbox_ready": state.singbox_path.is_some() && state.wintun_path.is_some(),
            "is_admin": state.is_admin,
            "concurrency": data.settings.test_concurrency
        }
    })
}

pub(crate) fn prune_dangling_last_server(data: &mut AppData) {
    if let Some(lid) = data.settings.last_server_id.as_deref() {
        if !data.servers.iter().any(|s| s.id == lid) {
            data.settings.last_server_id = None;
        }
    }
}

async fn sync_after_sub_update(
    state: &AppState,
    data: &mut AppData,
    sub_id: &str,
    remaps: &HashMap<String, String>,
) {
    if let Some(lid) = data.settings.last_server_id.clone() {
        if let Some(new_id) = remaps.get(&lid) {
            data.settings.last_server_id = Some(new_id.clone());
        }
    }
    let mut mgr = state.vpn.lock().await;
    if let Some(active_id) = mgr.status.server_id.clone() {
        let current_id = if let Some(new_id) = remaps.get(&active_id) {
            mgr.status.server_id = Some(new_id.clone());
            new_id.clone()
        } else {
            active_id
        };
        if let Some(srv) = data.servers.iter().find(|s| s.id == current_id) {
            if srv.source_id.as_deref() == Some(sub_id) {
                mgr.status.server_name = Some(srv.name.clone());
                mgr.status.ping_ms = None;
                mgr.status.country = None;
            }
        }
    }
}


async fn auth_middleware(State(state): State<ServerState>, req: Request, next: Next) -> Response {
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let ok = origin
            .to_str()
            .map(|o| o == state.allowed_origin.as_str())
            .unwrap_or(false);
        if !ok {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "Unauthorized request (invalid Origin)." })),
            )
                .into_response();
        }
    }

    let provided = req
        .headers()
        .get("x-pd-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !constant_time_eq(provided.as_bytes(), state.api_token.as_bytes()) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Unauthorized request (invalid token)." })),
        )
            .into_response();
    }

    next.run(req).await
}

async fn index(State(state): State<ServerState>) -> impl IntoResponse {
    let token_script = format!(
        "<script>window.__PD_TOKEN__ = {};</script></head>",
        serde_json::to_string(state.api_token.as_str()).unwrap_or_else(|_| "\"\"".to_string())
    );
    let html = UI_HTML
        .replacen("/*__STYLES__*/", UI_CSS, 1)
        .replacen("/*__APP_JS__*/", UI_JS, 1)
        .replacen("</head>", &token_script, 1);
    (
        [(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")],
        Html(html),
    )
}

// ---------------------------------------------------------------------------
// API Endpoints
// ---------------------------------------------------------------------------

async fn api_state(State(state): State<ServerState>) -> Json<Value> {
    let vpn_status = check_alive_and_recover(&state.app).await;
    let data = state.app.store.lock().await.clone();
    Json(status_payload(&state.app, &data, &vpn_status))
}

async fn api_traffic(State(state): State<ServerState>) -> Json<Value> {
    let vpn_status = check_alive_and_recover(&state.app).await;
    let (rx_bps, tx_bps, rx_total, tx_total) = state
        .app
        .traffic
        .snapshot(vpn_status.connected && vpn_status.tunnel_active);

    Json(json!({
        "rx_bps": if vpn_status.connected { rx_bps } else { 0 },
        "tx_bps": if vpn_status.connected { tx_bps } else { 0 },
        "rx_total": rx_total,
        "tx_total": tx_total,
        "vpn": vpn_status
    }))
}

#[derive(Deserialize)]
struct ThemeReq {
    theme: String,
}

async fn api_set_theme(
    State(state): State<ServerState>,
    Json(req): Json<ThemeReq>,
) -> Json<Value> {
    let clean = if req.theme == "dark" {
        "dark".to_string()
    } else {
        "light".to_string()
    };

    {
        let mut data = state.app.store.lock().await;
        data.settings.theme = clean.clone();
        save_data(&state.app.data_path, &data).await;
    }

    let _ = state
        .event_tx
        .send_event(AppEvent::SetTheme(theme_from_str(&clean)));
    Json(json!({ "ok": true, "theme": clean }))
}

async fn api_update_settings(
    State(state): State<ServerState>,
    Json(mut incoming): Json<AppSettings>,
) -> Json<Value> {
    incoming.sanitize();

    let mut err_msg: Option<String> = None;

    let (old_settings, active_server) = {
        let mut data = state.app.store.lock().await;
        let old = data.settings.clone();
        if incoming.last_server_id.is_none() {
            incoming.last_server_id = old.last_server_id.clone();
        }
        if incoming.connection_mode == "singbox_tun" {
            if !state.app.is_admin {
                incoming.connection_mode = old.connection_mode.clone();
                err_msg = Some("Administrator privileges are required for sing-box TUN mode.".to_string());
            } else if state.app.wintun_path.is_none() || state.app.singbox_path.is_none() {
                incoming.connection_mode = old.connection_mode.clone();
                err_msg = Some("sing-box TUN files (pd-singbox.exe / wintun.dll) are missing from the core folder.".to_string());
            }
        }
        data.settings = incoming.clone();
        save_data(&state.app.data_path, &data).await;

        let active_id = { state.app.vpn.lock().await.status.server_id.clone() };
        let srv = active_id.and_then(|aid| data.servers.iter().find(|s| s.id == aid).cloned());
        (old, srv)
    };

    let _ = state
        .event_tx
        .send_event(AppEvent::SetTheme(theme_from_str(&incoming.theme)));

    let mut reconnected = false;

    if old_settings.auto_start != incoming.auto_start {
        let want_auto = incoming.auto_start;
        if let Err(e) = tokio::task::spawn_blocking(move || apply_auto_start_sync(want_auto))
            .await
            .unwrap_or_else(|e| Err(format!("Failed to configure auto-start: {e}")))
        {
            incoming.auto_start = old_settings.auto_start;
            let mut data = state.app.store.lock().await;
            data.settings.auto_start = old_settings.auto_start;
            save_data(&state.app.data_path, &data).await;
            err_msg = Some(e);
        }
    }

    let vpn_status = if let Some(srv) = active_server {
        if settings_require_reconnect(&old_settings, &incoming) {
            match connect_vpn_inner(&state.app, &srv, Some(&incoming.connection_mode)).await {
                Ok(st) => {
                    reconnected = true;
                    st
                }
                Err(e) => {
                    err_msg = Some(e);
                    state.app.vpn.lock().await.status.clone()
                }
            }
        } else {
            state.app.vpn.lock().await.status.clone()
        }
    } else {
        let mut mgr = state.app.vpn.lock().await;
        mgr.status.mode = incoming.connection_mode.clone();
        mgr.status.socks_port = incoming.socks_port;
        mgr.status.http_port = incoming.http_port;
        mgr.status.clone()
    };

    Json(json!({
        "ok": err_msg.is_none(),
        "error": err_msg,
        "reconnected": reconnected,
        "settings": incoming,
        "vpn": vpn_status
    }))
}

#[derive(Deserialize)]
struct ModeReq {
    mode: String,
}

async fn api_set_mode(
    State(state): State<ServerState>,
    Json(req): Json<ModeReq>,
) -> Json<Value> {
    let target_mode = match req.mode.as_str() {
        "singbox_tun" | "tunnel" | "xray_tun" => "singbox_tun".to_string(),
        _ => "system_proxy".to_string(),
    };

    if target_mode == "singbox_tun" {
        if !state.app.is_admin {
            return Json(json!({
                "ok": false,
                "needs_admin": true,
                "error": "Administrator privileges are required for sing-box TUN mode."
            }));
        }
        if state.app.wintun_path.is_none() || state.app.singbox_path.is_none() {
            return Json(json!({
                "ok": false,
                "needs_driver": true,
                "error": "sing-box TUN files (pd-singbox.exe / wintun.dll) are missing from the core folder."
            }));
        }
    }

    let (active_server, settings) = {
        let mut data = state.app.store.lock().await;
        data.settings.connection_mode = target_mode.clone();
        save_data(&state.app.data_path, &data).await;
        let active_id = { state.app.vpn.lock().await.status.server_id.clone() };
        let srv = active_id.and_then(|aid| data.servers.iter().find(|s| s.id == aid).cloned());
        (srv, data.settings.clone())
    };

    if let Some(srv) = active_server {
        match connect_vpn_inner(&state.app, &srv, Some(&target_mode)).await {
            Ok(st) => Json(json!({
                "ok": true,
                "reconnected": true,
                "settings": settings,
                "vpn": st
            })),
            Err(e) => {
                let fallback = disconnect_vpn_inner(&state.app).await;
                Json(json!({
                    "ok": false,
                    "error": e,
                    "settings": settings,
                    "vpn": fallback
                }))
            }
        }
    } else {
        let mut mgr = state.app.vpn.lock().await;
        mgr.status.mode = target_mode;
        let st = mgr.status.clone();
        Json(json!({
            "ok": true,
            "reconnected": false,
            "settings": settings,
            "vpn": st
        }))
    }
}

async fn api_elevate(State(state): State<ServerState>) -> Json<Value> {
    if state.app.is_admin {
        return Json(json!({ "ok": true, "already_admin": true }));
    }
    let res = tokio::task::spawn_blocking(relaunch_as_admin)
        .await
        .unwrap_or_else(|e| Err(format!("Failed to request administrator privileges: {e}")));

    match res {
        Ok(_) => {
            let _ = disconnect_vpn_inner(&state.app).await;
            let tx = state.event_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                let _ = tx.send_event(AppEvent::Quit);
            });
            Json(json!({ "ok": true }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize)]
struct ManualAddReq {
    text: String,
}

async fn api_add_manual(
    State(state): State<ServerState>,
    Json(req): Json<ManualAddReq>,
) -> Json<Value> {
    let uris = extract_uris_from_payload(&req.text);
    let mut added = 0usize;
    let mut duplicate = 0usize;
    let mut invalid = 0usize;

    let servers = {
        let mut data = state.app.store.lock().await;
        let mut seen: HashMap<String, bool> = data
            .servers
            .iter()
            .filter(|s| s.source_id.is_none())
            .map(|s| (s.uri.clone(), true))
            .collect();

        for uri in uris {
            if seen.contains_key(&uri) {
                duplicate += 1;
                continue;
            }
            if let Some((proto, remark, _)) = parse_uri(&uri) {
                let id = fnv1a_hex(&format!("manual|{uri}"));
                data.servers.push(ServerItem {
                    id,
                    uri: uri.clone(),
                    name: remark,
                    protocol: proto.to_string(),
                    source_id: None,
                    ping_ms: None,
                    country: None,
                    gemini: String::new(),
                    favorite: false,
                    tested_at: None,
                    note: String::new(),
                });
                seen.insert(uri, true);
                added += 1;
            } else {
                invalid += 1;
            }
        }
        save_data(&state.app.data_path, &data).await;
        data.servers.clone()
    };

    Json(json!({
        "ok": true,
        "servers": servers,
        "added": added,
        "duplicate": duplicate,
        "invalid": invalid
    }))
}

async fn api_toggle_favorite(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> Json<Value> {
    let mut fav = false;
    let found = {
        let mut data = state.app.store.lock().await;
        if let Some(s) = data.servers.iter_mut().find(|x| x.id == id) {
            s.favorite = !s.favorite;
            fav = s.favorite;
            save_data(&state.app.data_path, &data).await;
            true
        } else {
            false
        }
    };
    Json(json!({ "ok": found, "favorite": fav }))
}

async fn api_delete_server(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> Json<Value> {
    let active_id = { state.app.vpn.lock().await.status.server_id.clone() };
    let vpn_status = if active_id.as_deref() == Some(id.as_str()) {
        disconnect_vpn_inner(&state.app).await
    } else {
        state.app.vpn.lock().await.status.clone()
    };

    let (servers, subs, last_server_id) = {
        let mut data = state.app.store.lock().await;
        data.servers.retain(|s| s.id != id);
        prune_dangling_last_server(&mut data);
        recount_subscriptions(&mut data);
        save_data(&state.app.data_path, &data).await;
        (
            data.servers.clone(),
            data.subscriptions.clone(),
            data.settings.last_server_id.clone(),
        )
    };

    Json(json!({
        "servers": servers,
        "subscriptions": subs,
        "vpn": vpn_status,
        "last_server_id": last_server_id
    }))
}

#[derive(Deserialize)]
struct ClearServersReq {
    source_id: Option<String>,
}

async fn api_clear_servers(
    State(state): State<ServerState>,
    Json(req): Json<ClearServersReq>,
) -> Json<Value> {
    let should_disconnect = {
        let active_id = state.app.vpn.lock().await.status.server_id.clone();
        let data = state.app.store.lock().await;
        active_id
            .and_then(|aid| {
                data.servers
                    .iter()
                    .find(|s| s.id == aid)
                    .map(|s| match req.source_id.as_deref() {
                        None => true,
                        Some("manual") => s.source_id.is_none(),
                        Some(sid) => s.source_id.as_deref() == Some(sid),
                    })
            })
            .unwrap_or(false)
    };

    let vpn_status = if should_disconnect {
        disconnect_vpn_inner(&state.app).await
    } else {
        state.app.vpn.lock().await.status.clone()
    };

    let (servers, subs, last_server_id) = {
        let mut data = state.app.store.lock().await;
        match req.source_id.as_deref() {
            None => data.servers.clear(),
            Some("manual") => data.servers.retain(|s| s.source_id.is_some()),
            Some(sid) => data.servers.retain(|s| s.source_id.as_deref() != Some(sid)),
        }
        prune_dangling_last_server(&mut data);
        recount_subscriptions(&mut data);
        save_data(&state.app.data_path, &data).await;
        (
            data.servers.clone(),
            data.subscriptions.clone(),
            data.settings.last_server_id.clone(),
        )
    };

    Json(json!({
        "servers": servers,
        "subscriptions": subs,
        "vpn": vpn_status,
        "last_server_id": last_server_id
    }))
}

#[derive(Deserialize)]
struct AddSubReq {
    name: String,
    url: String,
    #[serde(default)]
    use_proxy: bool,
    #[serde(default)]
    allow_insecure: bool,
}

async fn api_add_subscription(
    State(state): State<ServerState>,
    Json(req): Json<AddSubReq>,
) -> Json<Value> {
    let url = req.url.trim().to_string();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Json(
            json!({ "ok": false, "error": "Subscription URL must start with http:// or https://." }),
        );
    }

    let (vpn_connected, socks_port) = {
        let mgr = state.app.vpn.lock().await;
        (mgr.status.connected, mgr.status.socks_port)
    };

    let fetched = match fetch_subscription(
        &url,
        req.use_proxy,
        req.allow_insecure,
        vpn_connected,
        socks_port,
    )
    .await
    {
        Ok(f) => f,
        Err(e) => return Json(json!({ "ok": false, "error": e })),
    };

    let sub_id = gen_id("sub");
    let sub_name = if !req.name.trim().is_empty() {
        req.name.trim().to_string()
    } else if let Some(t) = fetched.title.clone() {
        t
    } else {
        Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_else(|| "New Subscription".to_string())
    };

    let (sub, added, skipped, subs, servers) = {
        let mut data = state.app.store.lock().await;
        let (added, skipped, _) = merge_sub_servers(&mut data, &sub_id, &fetched.uris);
        let sub = Subscription {
            id: sub_id,
            name: sub_name,
            url,
            use_proxy: req.use_proxy,
            allow_insecure: req.allow_insecure,
            last_updated: now_secs(),
            usage: fetched.usage,
            server_count: added,
        };
        data.subscriptions.push(sub.clone());
        save_data(&state.app.data_path, &data).await;
        (
            sub,
            added,
            skipped,
            data.subscriptions.clone(),
            data.servers.clone(),
        )
    };

    Json(json!({
        "ok": true,
        "subscription": sub,
        "added": added,
        "skipped": skipped,
        "subscriptions": subs,
        "servers": servers
    }))
}

async fn api_edit_subscription(
    State(state): State<ServerState>,
    Path(id): Path<String>,
    Json(req): Json<AddSubReq>,
) -> Json<Value> {
    let url = req.url.trim().to_string();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Json(
            json!({ "ok": false, "error": "Subscription URL must start with http:// or https://." }),
        );
    }

    let subs = {
        let mut data = state.app.store.lock().await;
        let Some(sub) = data.subscriptions.iter_mut().find(|s| s.id == id) else {
            return Json(json!({ "ok": false, "error": "Subscription not found." }));
        };
        if !req.name.trim().is_empty() {
            sub.name = req.name.trim().to_string();
        }
        sub.url = url;
        sub.use_proxy = req.use_proxy;
        sub.allow_insecure = req.allow_insecure;
        save_data(&state.app.data_path, &data).await;
        data.subscriptions.clone()
    };

    Json(json!({ "ok": true, "subscriptions": subs }))
}

async fn api_update_subscription(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> Json<Value> {
    let target = {
        let data = state.app.store.lock().await;
        data.subscriptions.iter().find(|s| s.id == id).cloned()
    };
    let Some(sub) = target else {
        return Json(json!({ "ok": false, "error": "Subscription not found." }));
    };

    let (vpn_connected, socks_port) = {
        let mgr = state.app.vpn.lock().await;
        (mgr.status.connected, mgr.status.socks_port)
    };

    let fetched = match fetch_subscription(
        &sub.url,
        sub.use_proxy,
        sub.allow_insecure,
        vpn_connected,
        socks_port,
    )
    .await
    {
        Ok(f) => f,
        Err(e) => return Json(json!({ "ok": false, "error": e })),
    };

    let (added, skipped, subs, servers, last_server_id) = {
        let mut data = state.app.store.lock().await;
        let (added, skipped, remaps) = merge_sub_servers(&mut data, &id, &fetched.uris);
        sync_after_sub_update(&state.app, &mut data, &id, &remaps).await;
        prune_dangling_last_server(&mut data);
        if let Some(s) = data.subscriptions.iter_mut().find(|x| x.id == id) {
            s.last_updated = now_secs();
            s.usage = fetched.usage;
            s.server_count = added;
        }
        save_data(&state.app.data_path, &data).await;
        (
            added,
            skipped,
            data.subscriptions.clone(),
            data.servers.clone(),
            data.settings.last_server_id.clone(),
        )
    };
    let vpn_status = state.app.vpn.lock().await.status.clone();

    Json(json!({
        "ok": true,
        "added": added,
        "skipped": skipped,
        "subscriptions": subs,
        "servers": servers,
        "last_server_id": last_server_id,
        "vpn": vpn_status
    }))
}

async fn api_update_all_subscriptions(State(state): State<ServerState>) -> Json<Value> {
    let list = { state.app.store.lock().await.subscriptions.clone() };
    let (vpn_connected, socks_port) = {
        let mgr = state.app.vpn.lock().await;
        (mgr.status.connected, mgr.status.socks_port)
    };
    let mut updated_count = 0usize;
    let mut failed: Vec<String> = Vec::new();

    for sub in list {
        match fetch_subscription(
            &sub.url,
            sub.use_proxy,
            sub.allow_insecure,
            vpn_connected,
            socks_port,
        )
        .await
        {
            Ok(fetched) => {
                let mut data = state.app.store.lock().await;
                let (added, _, remaps) = merge_sub_servers(&mut data, &sub.id, &fetched.uris);
                sync_after_sub_update(&state.app, &mut data, &sub.id, &remaps).await;
                prune_dangling_last_server(&mut data);
                if let Some(s) = data.subscriptions.iter_mut().find(|x| x.id == sub.id) {
                    s.last_updated = now_secs();
                    s.usage = fetched.usage;
                    s.server_count = added;
                }
                save_data(&state.app.data_path, &data).await;
                updated_count += 1;
            }
            Err(e) => {
                failed.push(format!("{}: {}", sub.name, e));
            }
        }
    }

    let data = state.app.store.lock().await.clone();
    let vpn_status = state.app.vpn.lock().await.status.clone();
    Json(json!({
        "ok": true,
        "updated_count": updated_count,
        "failed": failed,
        "subscriptions": data.subscriptions,
        "servers": data.servers,
        "last_server_id": data.settings.last_server_id,
        "vpn": vpn_status
    }))
}

async fn api_delete_subscription(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> Json<Value> {
    let should_disconnect = {
        let active_id = state.app.vpn.lock().await.status.server_id.clone();
        let data = state.app.store.lock().await;
        active_id
            .and_then(|aid| {
                data.servers
                    .iter()
                    .find(|s| s.id == aid)
                    .map(|s| s.source_id.as_deref() == Some(id.as_str()))
            })
            .unwrap_or(false)
    };

    let vpn_status = if should_disconnect {
        disconnect_vpn_inner(&state.app).await
    } else {
        state.app.vpn.lock().await.status.clone()
    };

    let (subs, servers, last_server_id) = {
        let mut data = state.app.store.lock().await;
        data.subscriptions.retain(|s| s.id != id);
        data.servers
            .retain(|s| s.source_id.as_deref() != Some(id.as_str()));
        prune_dangling_last_server(&mut data);
        save_data(&state.app.data_path, &data).await;
        (
            data.subscriptions.clone(),
            data.servers.clone(),
            data.settings.last_server_id.clone(),
        )
    };

    Json(json!({
        "subscriptions": subs,
        "servers": servers,
        "vpn": vpn_status,
        "last_server_id": last_server_id
    }))
}

#[derive(Deserialize)]
struct TestOneReq {
    id: String,
    #[serde(default)]
    ping_only: bool,
}

async fn api_test_one(
    State(state): State<ServerState>,
    Json(req): Json<TestOneReq>,
) -> Json<Value> {
    let (item, settings) = {
        let data = state.app.store.lock().await;
        let srv = data.servers.iter().find(|s| s.id == req.id).cloned();
        (srv, data.settings.clone())
    };
    let Some(server) = item else {
        return Json(json!({ "ok": false, "error": "Server not found." }));
    };

    let result = run_server_test(&state.app, server, &settings, req.ping_only).await;

    {
        let mut data = state.app.store.lock().await;
        if let Some(s) = data.servers.iter_mut().find(|x| x.id == result.id) {
            s.ping_ms = result.ping_ms;
            s.country = result.country.clone();
            s.gemini = result.gemini.clone();
            s.tested_at = result.tested_at;
        }
        save_data(&state.app.data_path, &data).await;
    }

    {
        let mut mgr = state.app.vpn.lock().await;
        if mgr.status.server_id.as_deref() == Some(result.id.as_str()) {
            mgr.status.country = result.country.clone();
            mgr.status.ping_ms = result.ping_ms;
        }
    }

    Json(json!({ "ok": true, "server": result }))
}

#[derive(Deserialize)]
struct VpnConnectReq {
    id: String,
}

async fn api_vpn_connect(
    State(state): State<ServerState>,
    Json(req): Json<VpnConnectReq>,
) -> Json<Value> {
    let (server, mode) = {
        let data = state.app.store.lock().await;
        let srv = data.servers.iter().find(|s| s.id == req.id).cloned();
        (srv, data.settings.connection_mode.clone())
    };
    let Some(target) = server else {
        return Json(json!({ "ok": false, "error": "Selected server not found." }));
    };

    match connect_vpn_inner(&state.app, &target, Some(&mode)).await {
        Ok(status) => {
            {
                let mut data = state.app.store.lock().await;
                data.settings.last_server_id = Some(target.id.clone());
                save_data(&state.app.data_path, &data).await;
            }
            let _ = state.event_tx.send_event(AppEvent::VpnChanged(true));
            Json(json!({ "ok": true, "vpn": status, "last_server_id": target.id }))
        }
        Err(e) => {
            let current = state.app.vpn.lock().await.status.clone();
            Json(json!({
                "ok": false,
                "error": e,
                "vpn": current
            }))
        }
    }
}

#[derive(Deserialize, Default)]
struct QuickConnectReq {
    #[serde(default)]
    prefer_best: bool,
}

pub(crate) fn pick_best_server(servers: &[ServerItem]) -> Option<ServerItem> {
    servers
        .iter()
        .min_by_key(|s| {
            let tier = if s.gemini == "OK" {
                0u8
            } else if s.ping_ms.is_some() {
                1
            } else {
                2
            };
            (tier, !s.favorite, s.ping_ms.unwrap_or(999_999))
        })
        .cloned()
}

async fn api_vpn_quick_connect(State(state): State<ServerState>, body: Bytes) -> Json<Value> {
    let req: QuickConnectReq = serde_json::from_slice(&body).unwrap_or_default();

    let (picked, mode) = {
        let data = state.app.store.lock().await;
        let by_last = if req.prefer_best {
            None
        } else {
            data.settings
                .last_server_id
                .as_deref()
                .and_then(|lid| data.servers.iter().find(|s| s.id == lid).cloned())
        };
        let best = by_last.or_else(|| pick_best_server(&data.servers));
        (best, data.settings.connection_mode.clone())
    };

    let Some(target) = picked else {
        return Json(json!({ "ok": false, "error": "No servers have been added yet." }));
    };

    match connect_vpn_inner(&state.app, &target, Some(&mode)).await {
        Ok(status) => {
            {
                let mut data = state.app.store.lock().await;
                data.settings.last_server_id = Some(target.id.clone());
                save_data(&state.app.data_path, &data).await;
            }
            let _ = state.event_tx.send_event(AppEvent::VpnChanged(true));
            Json(json!({ "ok": true, "vpn": status, "last_server_id": target.id }))
        }
        Err(e) => {
            let current = state.app.vpn.lock().await.status.clone();
            Json(json!({
                "ok": false,
                "error": e,
                "vpn": current
            }))
        }
    }
}

async fn api_vpn_disconnect(State(state): State<ServerState>) -> Json<Value> {
    let status = disconnect_vpn_inner(&state.app).await;
    let _ = state.event_tx.send_event(AppEvent::VpnChanged(false));
    Json(json!({ "ok": true, "vpn": status }))
}

async fn api_vpn_ping(State(state): State<ServerState>) -> Json<Value> {
    let settings = { state.app.store.lock().await.settings.clone() };
    match ping_active_vpn(&state.app, &settings).await {
        Ok((server_id, ping_ms)) => {
            {
                let mut data = state.app.store.lock().await;
                if let Some(s) = data.servers.iter_mut().find(|x| x.id == server_id) {
                    s.ping_ms = ping_ms;
                    s.tested_at = Some(now_secs());
                }
                save_data(&state.app.data_path, &data).await;
            }
            let vpn = state.app.vpn.lock().await.status.clone();
            Json(json!({
                "ok": true,
                "server_id": server_id,
                "ping_ms": ping_ms,
                "vpn": vpn
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

async fn api_core_info(State(state): State<ServerState>) -> Json<Value> {
    let core_path = state.app.core_path.clone();
    let tun_path = state.app.tun_path.clone();
    let singbox_path = state.app.singbox_path.clone();
    let info = tokio::task::spawn_blocking(move || {
        get_core_asset_info(&core_path, tun_path.as_deref(), singbox_path.as_deref())
    })
    .await
    .unwrap_or_default();
    Json(json!({ "ok": true, "core_info": info }))
}

#[derive(Deserialize, Default)]
struct CoreUpdateReq {
    #[serde(default = "default_true")]
    use_proxy: bool,
}

fn default_true() -> bool {
    true
}

async fn api_update_core(State(state): State<ServerState>, body: Bytes) -> Json<Value> {
    let req: CoreUpdateReq = serde_json::from_slice(&body).unwrap_or_default();
    match update_xray_core(&state.app, req.use_proxy).await {
        Ok((tag, info)) => {
            let vpn = state.app.vpn.lock().await.status.clone();
            Json(json!({
                "ok": true,
                "tag": tag,
                "core_info": info,
                "vpn": vpn
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize, Default)]
struct GeoUpdateReq {
    source: Option<String>,
    #[serde(default = "default_true")]
    use_proxy: bool,
}

async fn api_update_geo(State(state): State<ServerState>, body: Bytes) -> Json<Value> {
    let req: GeoUpdateReq = serde_json::from_slice(&body).unwrap_or_default();
    let source = match req.source {
        Some(s) if s == "iran" || s == "loyalsoldier" => s,
        _ => state.app.store.lock().await.settings.geo_source.clone(),
    };
    match update_geo_files(&state.app, &source, req.use_proxy).await {
        Ok(info) => {
            let settings = {
                let mut data = state.app.store.lock().await;
                if data.settings.geo_source != source {
                    data.settings.geo_source = source.clone();
                    save_data(&state.app.data_path, &data).await;
                }
                data.settings.clone()
            };
            Json(json!({
                "ok": true,
                "source": source,
                "core_info": info,
                "settings": settings
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize)]
struct CleanServersReq {
    #[serde(default)]
    remove_dead: bool,
    #[serde(default)]
    remove_duplicates: bool,
}

async fn api_clean_servers(
    State(state): State<ServerState>,
    Json(req): Json<CleanServersReq>,
) -> Json<Value> {
    let active_id = { state.app.vpn.lock().await.status.server_id.clone() };
    let (removed, servers, subs) = {
        let mut data = state.app.store.lock().await;
        let before = data.servers.len();
        if req.remove_dead {
            data.servers.retain(|s| {
                if active_id.as_deref() == Some(s.id.as_str()) {
                    return true;
                }
                !(s.tested_at.is_some() && s.ping_ms.is_none())
            });
        }
        if req.remove_duplicates {
            let mut seen = HashSet::new();
            data.servers.retain(|s| {
                let key = s.uri.trim().to_string();
                seen.insert(key)
            });
        }
        let removed = before.saturating_sub(data.servers.len());
        recount_subscriptions(&mut data);
        prune_dangling_last_server(&mut data);
        save_data(&state.app.data_path, &data).await;
        (removed, data.servers.clone(), data.subscriptions.clone())
    };
    Json(json!({
        "ok": true,
        "removed": removed,
        "servers": servers,
        "subscriptions": subs
    }))
}

#[derive(Deserialize)]
struct ServerNoteReq {
    note: String,
}

async fn api_set_server_note(
    State(state): State<ServerState>,
    Path(id): Path<String>,
    Json(req): Json<ServerNoteReq>,
) -> Json<Value> {
    let clean = req.note.trim().chars().take(120).collect::<String>();
    let found = {
        let mut data = state.app.store.lock().await;
        if let Some(s) = data.servers.iter_mut().find(|x| x.id == id) {
            s.note = clean.clone();
            save_data(&state.app.data_path, &data).await;
            true
        } else {
            false
        }
    };
    Json(json!({ "ok": found, "note": clean }))
}

async fn api_server_qr(
    State(state): State<ServerState>,
    Path(id): Path<String>,
) -> Json<Value> {
    let uri = {
        let data = state.app.store.lock().await;
        data.servers
            .iter()
            .find(|s| s.id == id)
            .map(|s| (s.name.clone(), s.uri.clone(), s.note.clone()))
    };
    let Some((name, uri, note)) = uri else {
        return Json(json!({ "ok": false, "error": "Server not found." }));
    };
    match QrCode::new(uri.as_bytes()) {
        Ok(code) => {
            let svg_str = code
                .render::<svg::Color>()
                .min_dimensions(220, 220)
                .dark_color(svg::Color("#0f172a"))
                .light_color(svg::Color("#ffffff"))
                .build();
            Json(json!({
                "ok": true,
                "name": name,
                "uri": uri,
                "note": note,
                "svg": svg_str
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": format!("QR generation failed: {e}") })),
    }
}

async fn api_check_services(State(state): State<ServerState>) -> Json<Value> {
    match check_active_services(&state.app).await {
        Ok(result) => Json(json!({ "ok": true, "result": result })),
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

async fn api_speedtest(State(state): State<ServerState>) -> Json<Value> {
    match run_active_speedtest(&state.app).await {
        Ok(result) => Json(json!({ "ok": true, "result": result })),
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

async fn api_logs(State(state): State<ServerState>) -> Json<Value> {
    Json(json!({ "ok": true, "logs": state.app.snapshot_logs() }))
}

async fn api_clear_logs(State(state): State<ServerState>) -> Json<Value> {
    state.app.clear_logs();
    Json(json!({ "ok": true }))
}

async fn api_update_singbox(State(state): State<ServerState>, body: Bytes) -> Json<Value> {
    let req: CoreUpdateReq = serde_json::from_slice(&body).unwrap_or_default();
    match update_singbox_core(&state.app, req.use_proxy).await {
        Ok((tag, info)) => {
            let vpn = state.app.vpn.lock().await.status.clone();
            Json(json!({
                "ok": true,
                "tag": tag,
                "core_info": info,
                "vpn": vpn
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

async fn api_backup_export(State(state): State<ServerState>) -> Json<Value> {
    let data = state.app.store.lock().await.clone();
    Json(json!({ "ok": true, "backup": data }))
}

async fn api_backup_import(State(state): State<ServerState>, body: Bytes) -> Json<Value> {
    let parsed: Result<AppData, _> = serde_json::from_slice(&body).or_else(|_| {
        let wrapper: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        serde_json::from_value(wrapper["backup"].clone()).map_err(|e| e.to_string())
    });
    let Ok(mut incoming) = parsed else {
        return Json(json!({ "ok": false, "error": "Invalid backup JSON file." }));
    };
    incoming.settings.sanitize();
    recount_subscriptions(&mut incoming);
    prune_dangling_last_server(&mut incoming);
    {
        let mut data = state.app.store.lock().await;
        *data = incoming;
        save_data(&state.app.data_path, &data).await;
    }
    state.app.push_log("Backup imported successfully.");
    Json(json!({ "ok": true }))
}

pub fn build_router(state: ServerState) -> Router {
    let api_routes = Router::new()
        .route("/state", get(api_state))
        .route("/traffic", get(api_traffic))
        .route("/theme", post(api_set_theme))
        .route("/settings", post(api_update_settings))
        .route("/mode", post(api_set_mode))
        .route("/elevate", post(api_elevate))
        .route("/servers/manual", post(api_add_manual))
        .route("/servers/clear", post(api_clear_servers))
        .route("/servers/clean", post(api_clean_servers))
        .route("/servers/:id/favorite", post(api_toggle_favorite))
        .route("/servers/:id/note", post(api_set_server_note))
        .route("/servers/:id/qr", get(api_server_qr))
        .route("/servers/:id", delete(api_delete_server))
        .route("/subscriptions", post(api_add_subscription))
        .route(
            "/subscriptions/update-all",
            post(api_update_all_subscriptions),
        )
        .route("/subscriptions/:id/edit", post(api_edit_subscription))
        .route("/subscriptions/:id/update", post(api_update_subscription))
        .route("/subscriptions/:id", delete(api_delete_subscription))
        .route("/test", post(api_test_one))
        .route("/vpn/connect", post(api_vpn_connect))
        .route("/vpn/quick-connect", post(api_vpn_quick_connect))
        .route("/vpn/disconnect", post(api_vpn_disconnect))
        .route("/vpn/ping", post(api_vpn_ping))
        .route("/vpn/check-services", post(api_check_services))
        .route("/vpn/speedtest", post(api_speedtest))
        .route("/logs", get(api_logs))
        .route("/logs/clear", post(api_clear_logs))
        .route("/core/info", get(api_core_info))
        .route("/core/update", post(api_update_core))
        .route("/core/update-singbox", post(api_update_singbox))
        .route("/geo/update", post(api_update_geo))
        .route("/backup/export", get(api_backup_export))
        .route("/backup/import", post(api_backup_import))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .route("/", get(index))
        .nest("/api", api_routes)
        .with_state(state)
}
