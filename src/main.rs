#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;
mod engine;

use api::{build_router, pick_best_server, theme_from_str, ServerState};
use engine::*;
use std::collections::VecDeque;
use std::sync::Arc;
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
    window::{Theme, WindowBuilder},
};
use tokio::sync::{mpsc, Mutex};
#[cfg(windows)]
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    Icon as TrayIconImage, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent,
};
use wry::{WebContext, WebViewBuilder};

#[cfg(windows)]
const EMBEDDED_ICON: &[u8] = include_bytes!("../assets/icon.ico");

pub enum AppEvent {
    SetTheme(Theme),
    ShowWindow,
    VpnChanged(bool),
    ToggleVpn,
    SwitchMode(String),
    Quit,
}

enum BackendCmd {
    ToggleVpn,
    SwitchMode(String),
}

#[cfg(windows)]
fn load_tray_icon(connected: bool) -> Option<TrayIconImage> {
    if let Ok(img) = image::load_from_memory_with_format(EMBEDDED_ICON, image::ImageFormat::Ico) {
        let mut rgba = img.into_rgba8();
        let (w, h) = rgba.dimensions();
        // Overlay a crisp status dot in the bottom-right corner (emerald green when connected)
        if connected && w >= 16 && h >= 16 {
            let r = (w / 5).max(3) as i32;
            let cx = (w as i32) - r - 1;
            let cy = (h as i32) - r - 1;
            for y in 0..h as i32 {
                for x in 0..w as i32 {
                    let d2 = (x - cx) * (x - cx) + (y - cy) * (y - cy);
                    if d2 <= r * r {
                        rgba.put_pixel(x as u32, y as u32, image::Rgba([22, 163, 74, 255]));
                    } else if d2 <= (r + 1) * (r + 1) {
                        rgba.put_pixel(x as u32, y as u32, image::Rgba([255, 255, 255, 255]));
                    }
                }
            }
        }
        if let Ok(icon) = TrayIconImage::from_rgba(rgba.into_raw(), w, h) {
            return Some(icon);
        }
    }
    None
}

#[cfg(windows)]
fn spawn_global_hotkey_listener(proxy: EventLoopProxy<AppEvent>) {
    std::thread::spawn(move || {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
            RegisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetMessageW, MSG, WM_HOTKEY};
        unsafe {
            // Ctrl + Alt + V (VK_V = 0x56)
            if RegisterHotKey(std::ptr::null_mut(), 1, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, 0x56)
                == 0
            {
                return;
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                if msg.message == WM_HOTKEY && msg.wParam == 1 {
                    let _ = proxy.send_event(AppEvent::ToggleVpn);
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Security Middleware & Index HTML
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// Backend startup & Native Desktop Window + System Tray
// ---------------------------------------------------------------------------

fn start_backend(
    cleanup: Arc<CleanupState>,
    event_tx: EventLoopProxy<AppEvent>,
) -> (u16, Theme, mpsc::UnboundedSender<BackendCmd>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<BackendCmd>();
    std::thread::spawn(move || {
        // Keep thread pool lean (2-4 workers) for lower RAM and battery usage.
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(2);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .expect("failed to build runtime");
        rt.block_on(async move {
            let data_path = resolve_data_path();
            let core_path = resolve_core_path();
            let tun_path = resolve_tun_path();
            let singbox_path = resolve_singbox_path();
            let wintun_path = resolve_wintun_path();
            let is_admin = check_is_admin();

            let initial_data = load_data(&data_path);
            let initial_theme = theme_from_str(&initial_data.settings.theme);
            let init_mode = initial_data.settings.connection_mode.clone();
            let socks_port = initial_data.settings.socks_port;
            let http_port = initial_data.settings.http_port;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("failed to bind local port");
            let port = listener.local_addr().unwrap().port();
            let api_token = Arc::new(generate_session_token());
            let allowed_origin = Arc::new(format!("http://127.0.0.1:{port}"));

            let app_state = AppState {
                store: Arc::new(Mutex::new(initial_data)),
                vpn: Arc::new(Mutex::new(VpnManager::new(&init_mode, socks_port, http_port))),
                op_lock: Arc::new(Mutex::new(())),
                cleanup,
                traffic: Arc::new(TrafficCounters::new()),
                data_path,
                core_path,
                tun_path,
                singbox_path,
                wintun_path,
                is_admin,
                logs: Arc::new(std::sync::Mutex::new(VecDeque::with_capacity(300))),
            };
            app_state.push_log("SHINDESK VPN started.");

            // Handle Tray & Global Hotkey commands (Connect/Disconnect, Mode switch)
            let cmd_app = app_state.clone();
            let cmd_ev = event_tx.clone();
            tokio::spawn(async move {
                while let Some(cmd) = cmd_rx.recv().await {
                    match cmd {
                        BackendCmd::ToggleVpn => {
                            let (connected, hotkey_ok) = {
                                let c = cmd_app.vpn.lock().await.status.connected;
                                let hk = cmd_app.store.lock().await.settings.hotkey_enabled;
                                (c, hk)
                            };
                            if !hotkey_ok && !connected {
                                continue;
                            }
                            if connected {
                                let _ = disconnect_vpn_inner(&cmd_app).await;
                                let _ = cmd_ev.send_event(AppEvent::VpnChanged(false));
                            } else {
                                let target = {
                                    let data = cmd_app.store.lock().await;
                                    data.settings
                                        .last_server_id
                                        .as_deref()
                                        .and_then(|lid| {
                                            data.servers.iter().find(|s| s.id == lid).cloned()
                                        })
                                        .or_else(|| pick_best_server(&data.servers))
                                };
                                if let Some(srv) = target {
                                    if connect_vpn_inner(&cmd_app, &srv, None).await.is_ok() {
                                        let _ = cmd_ev.send_event(AppEvent::VpnChanged(true));
                                    }
                                }
                            }
                        }
                        BackendCmd::SwitchMode(mode) => {
                            let active_srv = {
                                let mut data = cmd_app.store.lock().await;
                                data.settings.connection_mode = mode.clone();
                                save_data(&cmd_app.data_path, &data).await;
                                let aid = cmd_app.vpn.lock().await.status.server_id.clone();
                                aid.and_then(|id| data.servers.iter().find(|s| s.id == id).cloned())
                            };
                            if let Some(srv) = active_srv {
                                let ok = connect_vpn_inner(&cmd_app, &srv, Some(&mode))
                                    .await
                                    .is_ok();
                                let _ = cmd_ev.send_event(AppEvent::VpnChanged(ok));
                            } else {
                                cmd_app.vpn.lock().await.status.mode = mode;
                            }
                        }
                    }
                }
            });

            // Auto-update subscriptions background task (checks every 15 minutes)
            let sub_app = app_state.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(900)).await;
                    let (hours, subs, socks_port, connected) = {
                        let data = sub_app.store.lock().await;
                        let mgr = sub_app.vpn.lock().await;
                        (
                            data.settings.sub_auto_update_hours,
                            data.subscriptions.clone(),
                            mgr.status.socks_port,
                            mgr.status.connected,
                        )
                    };
                    if hours == 0 || subs.is_empty() {
                        continue;
                    }
                    let interval_secs = (hours as u64) * 3600;
                    let now = now_secs();
                    for sub in subs {
                        if now.saturating_sub(sub.last_updated) < interval_secs {
                            continue;
                        }
                        let use_proxy = sub.use_proxy && connected;
                        if let Ok(fetched) = fetch_subscription(
                            &sub.url,
                            use_proxy,
                            connected,
                            sub.allow_insecure,
                            socks_port,
                        )
                        .await
                        {
                            let mut data = sub_app.store.lock().await;
                            let (_, _, _) =
                                merge_sub_servers(&mut data, &sub.id, &fetched.uris);
                            if let Some(s) = data.subscriptions.iter_mut().find(|x| x.id == sub.id)
                            {
                                s.last_updated = now_secs();
                                if fetched.usage.is_some() {
                                    s.usage = fetched.usage;
                                }
                            }
                            recount_subscriptions(&mut data);
                            save_data(&sub_app.data_path, &data).await;
                            sub_app.push_log(format!("Auto-updated subscription: {}", sub.name));
                        }
                    }
                }
            });

            let state = ServerState {
                app: app_state,
                event_tx,
                api_token,
                allowed_origin,
            };

            let app = build_router(state);

            let _ = tx.send((port, initial_theme));
            let _ = axum::serve(listener, app).await;
        });
    });
    let (port, theme) = rx.recv().expect("backend did not start");
    (port, theme, cmd_tx)
}

fn main() {
    let wait_for_previous = std::env::args().any(|a| a == "--elevated");

    #[cfg(windows)]
    if !check_is_admin() && !wait_for_previous && relaunch_as_admin().is_ok() {
        return;
    }

    let Some(single_instance) = acquire_single_instance(wait_for_previous) else {
        return;
    };

    let recovery_path = resolve_recovery_path();
    recover_from_previous_crash(&recovery_path);

    let cleanup = Arc::new(CleanupState::new(recovery_path));
    install_shutdown_handler(cleanup.clone());

    let event_loop = EventLoopBuilder::<AppEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    #[cfg(windows)]
    let proxy_for_tray = proxy.clone();
    #[cfg(windows)]
    spawn_global_hotkey_listener(proxy.clone());

    let (port, initial_theme, cmd_tx) = start_backend(cleanup.clone(), proxy);
    let url = format!("http://127.0.0.1:{port}");

    let window = WindowBuilder::new()
        .with_title("SHINDESK VPN")
        .with_inner_size(LogicalSize::new(960.0, 700.0))
        .with_min_inner_size(LogicalSize::new(720.0, 520.0))
        .with_theme(Some(initial_theme))
        .build(&event_loop)
        .expect("failed to create window");

    let mut web_context = WebContext::new(Some(resolve_webview_dir()));
    let webview = WebViewBuilder::with_web_context(&mut web_context)
        .with_url(&url)
        .build(&window)
        .expect("failed to create webview");

    #[cfg(windows)]
    let tray_icon = {
        let tray_menu = Menu::new();
        let item_show = MenuItem::new("Open SHINDESK VPN", true, None);
        let item_toggle = MenuItem::new("Connect / Disconnect (Ctrl+Alt+V)", true, None);
        let item_proxy = MenuItem::new("Mode: System Proxy", true, None);
        let item_tun = MenuItem::new("Mode: sing-box TUN", true, None);
        let item_exit = MenuItem::new("Exit", true, None);
        let _ = tray_menu.append(&item_show);
        let _ = tray_menu.append(&item_toggle);
        let _ = tray_menu.append(&PredefinedMenuItem::separator());
        let _ = tray_menu.append(&item_proxy);
        let _ = tray_menu.append(&item_tun);
        let _ = tray_menu.append(&PredefinedMenuItem::separator());
        let _ = tray_menu.append(&item_exit);

        let mut tray_builder = TrayIconBuilder::new()
            .with_tooltip("SHINDESK VPN (Disconnected)")
            .with_menu(Box::new(tray_menu));
        if let Some(icon) = load_tray_icon(false) {
            tray_builder = tray_builder.with_icon(icon);
        }
        let icon = tray_builder.build().ok();

        let menu_tx = proxy_for_tray.clone();
        let show_id = item_show.id().clone();
        let toggle_id = item_toggle.id().clone();
        let proxy_id = item_proxy.id().clone();
        let tun_id = item_tun.id().clone();
        let exit_id = item_exit.id().clone();
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            if event.id == show_id {
                let _ = menu_tx.send_event(AppEvent::ShowWindow);
            } else if event.id == toggle_id {
                let _ = menu_tx.send_event(AppEvent::ToggleVpn);
            } else if event.id == proxy_id {
                let _ = menu_tx.send_event(AppEvent::SwitchMode("system_proxy".to_string()));
            } else if event.id == tun_id {
                let _ = menu_tx.send_event(AppEvent::SwitchMode("singbox_tun".to_string()));
            } else if event.id == exit_id {
                let _ = menu_tx.send_event(AppEvent::Quit);
            }
        }));

        let tray_click_tx = proxy_for_tray;
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = tray_click_tx.send_event(AppEvent::ShowWindow);
            }
        }));
        icon
    };

    #[cfg(windows)]
    let tray_available = tray_icon.is_some();
    #[cfg(not(windows))]
    let tray_available = false;

    event_loop.run(move |event, _, control_flow| {
        let _ = (&webview, &web_context, &single_instance);
        #[cfg(windows)]
        let _ = &tray_icon;

        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if tray_available {
                    window.set_visible(false);
                } else {
                    cleanup.force_cleanup_sync();
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(AppEvent::ShowWindow) => {
                window.set_visible(true);
                window.set_focus();
            }
            Event::UserEvent(AppEvent::SetTheme(theme)) => {
                window.set_theme(Some(theme));
            }
            Event::UserEvent(AppEvent::VpnChanged(connected)) => {
                #[cfg(windows)]
                if let Some(ref tray) = tray_icon {
                    if let Some(ic) = load_tray_icon(connected) {
                        let _ = tray.set_icon(Some(ic));
                    }
                    let tip = if connected {
                        "SHINDESK VPN (Connected)"
                    } else {
                        "SHINDESK VPN (Disconnected)"
                    };
                    let _ = tray.set_tooltip(Some(tip));
                }
            }
            Event::UserEvent(AppEvent::ToggleVpn) => {
                let _ = cmd_tx.send(BackendCmd::ToggleVpn);
            }
            Event::UserEvent(AppEvent::SwitchMode(mode)) => {
                let _ = cmd_tx.send(BackendCmd::SwitchMode(mode));
            }
            Event::UserEvent(AppEvent::Quit) => {
                cleanup.force_cleanup_sync();
                *control_flow = ControlFlow::Exit;
            }
            Event::LoopDestroyed => {
                cleanup.force_cleanup_sync();
            }
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::api::{constant_time_eq, pick_best_server, prune_dangling_last_server};
    use super::*;

    fn mk_server(id: &str, ping: Option<u64>, gemini: &str, fav: bool) -> ServerItem {
        ServerItem {
            id: id.into(),
            uri: format!("vless://u@1.1.1.1:443#{id}"),
            name: id.into(),
            protocol: "VLESS".into(),
            source_id: None,
            ping_ms: ping,
            country: None,
            gemini: gemini.into(),
            favorite: fav,
            tested_at: Some(1),
            note: String::new(),
        }
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"secret123", b"secret123"));
        assert!(!constant_time_eq(b"secret123", b"secret124"));
        assert!(!constant_time_eq(b"secret", b"secret123"));
    }

    #[test]
    fn pick_best_server_prefers_gemini_ok_and_lowest_ping() {
        let list = vec![
            mk_server("fast_blocked", Some(40), "BLOCK", false),
            mk_server("gem_slow", Some(220), "OK", false),
            mk_server("gem_fast", Some(110), "OK", false),
            mk_server("gem_fav", Some(150), "OK", true),
        ];
        let picked = pick_best_server(&list).expect("should pick server");
        assert_eq!(picked.id, "gem_fav");
    }

    #[test]
    fn prune_dangling_last_server_clears_removed_id() {
        let mut data = AppData::default();
        data.servers.push(mk_server("s1", Some(100), "OK", false));
        data.settings.last_server_id = Some("s_missing".into());
        prune_dangling_last_server(&mut data);
        assert!(data.settings.last_server_id.is_none());

        data.settings.last_server_id = Some("s1".into());
        prune_dangling_last_server(&mut data);
        assert_eq!(data.settings.last_server_id.as_deref(), Some("s1"));
    }
}
