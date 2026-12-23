pub mod api;
pub mod engine;

use api::{build_router, ServerState};
use engine::*;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use tokio::sync::Mutex;

struct RuntimeHolder {
    app: AppState,
    rt_handle: tokio::runtime::Handle,
    port: u16,
}

static GLOBAL_RUNTIME: OnceLock<RuntimeHolder> = OnceLock::new();

pub fn start_backend_server(
    files_dir: PathBuf,
    cache_dir: PathBuf,
    native_lib_dir: PathBuf,
    hooks: Arc<dyn PlatformVpnHooks>,
) -> u16 {
    if let Some(existing) = GLOBAL_RUNTIME.get() {
        return existing.port;
    }

    let (tx, rx) = std::sync::mpsc::channel::<u16>();

    std::thread::spawn(move || {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(2);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .expect("failed to build tokio runtime");
        let rt_handle = rt.handle().clone();

        rt.block_on(async move {
            let _ = std::fs::create_dir_all(&files_dir);
            let _ = std::fs::create_dir_all(&cache_dir);
            let asset_dir = files_dir.join("geo");
            let _ = std::fs::create_dir_all(&asset_dir);

            let data_path = files_dir.join("shindesk_data.json");
            let core_path = native_lib_dir.join("libxray.so");
            let sb_candidate = native_lib_dir.join("libsingbox.so");
            let singbox_path = if sb_candidate.exists() {
                Some(sb_candidate)
            } else {
                None
            };

            let initial_data = load_data(&data_path);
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
                cleanup: Arc::new(CleanupState::new()),
                traffic: Arc::new(TrafficCounters::new()),
                data_path,
                cache_dir,
                asset_dir,
                core_path,
                singbox_path,
                logs: Arc::new(std::sync::Mutex::new(VecDeque::with_capacity(300))),
                hooks,
            };
            app_state.push_log("SHINDESK VPN Android (Rust Core) started.");

            let _ = GLOBAL_RUNTIME.set(RuntimeHolder {
                app: app_state.clone(),
                rt_handle,
                port,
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
                            sub.allow_insecure,
                            connected,
                            socks_port,
                        )
                        .await
                        {
                            let mut data = sub_app.store.lock().await;
                            let (_, _, _) = merge_sub_servers(&mut data, &sub.id, &fetched.uris);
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
                api_token,
                allowed_origin,
            };

            let app = build_router(state);
            let _ = tx.send(port);
            let _ = axum::serve(listener, app).await;
        });
    });

    rx.recv().unwrap_or(0)
}

#[cfg(target_os = "android")]
mod android_jni {
    use super::*;
    use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
    use jni::sys::{jint, jlong};
    use jni::{JNIEnv, JavaVM};

    struct AndroidJniHooks {
        vm: JavaVM,
        callback: GlobalRef,
    }

    impl PlatformVpnHooks for AndroidJniHooks {
        fn start_android_vpn(&self, params: &VpnStartParams) {
            let Ok(mut env) = self.vm.attach_current_thread() else {
                return;
            };
            let json_str = serde_json::to_string(params).unwrap_or_else(|_| "{}".to_string());
            let Ok(jstr) = env.new_string(&json_str) else {
                return;
            };
            let _ = env.call_method(
                self.callback.as_obj(),
                "onRequestStartVpn",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&jstr)],
            );
            let _ = env.exception_clear();
        }

        fn stop_android_vpn(&self) {
            let Ok(mut env) = self.vm.attach_current_thread() else {
                return;
            };
            let _ = env.call_method(
                self.callback.as_obj(),
                "onRequestStopVpn",
                "()V",
                &[],
            );
            let _ = env.exception_clear();
        }

        fn on_theme_changed(&self, dark: bool) {
            let Ok(mut env) = self.vm.attach_current_thread() else {
                return;
            };
            let _ = env.call_method(
                self.callback.as_obj(),
                "onThemeChanged",
                "(Z)V",
                &[JValue::Bool(if dark { 1 } else { 0 })],
            );
            let _ = env.exception_clear();
        }
    }

    fn get_string(env: &mut JNIEnv, s: JString) -> String {
        env.get_string(&s)
            .map(|js| js.into())
            .unwrap_or_default()
    }

    #[no_mangle]
    pub extern "system" fn Java_com_shindesk_vpn_NativeCore_nativeStartServer(
        mut env: JNIEnv,
        _class: JClass,
        files_dir: JString,
        cache_dir: JString,
        native_lib_dir: JString,
        callback: JObject,
    ) -> jint {
        let files = PathBuf::from(get_string(&mut env, files_dir));
        let cache = PathBuf::from(get_string(&mut env, cache_dir));
        let libs = PathBuf::from(get_string(&mut env, native_lib_dir));

        let hooks: Arc<dyn PlatformVpnHooks> = match (env.get_java_vm(), env.new_global_ref(callback))
        {
            (Ok(vm), Ok(cb)) => Arc::new(AndroidJniHooks { vm, callback: cb }),
            _ => Arc::new(NoopPlatformHooks),
        };

        start_backend_server(files, cache, libs, hooks) as jint
    }

    #[no_mangle]
    pub extern "system" fn Java_com_shindesk_vpn_NativeCore_nativeUpdateTraffic(
        _env: JNIEnv,
        _class: JClass,
        rx_total: jlong,
        tx_total: jlong,
    ) {
        if let Some(holder) = GLOBAL_RUNTIME.get() {
            holder
                .app
                .traffic
                .update_totals(rx_total.max(0) as u64, tx_total.max(0) as u64);
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_shindesk_vpn_NativeCore_nativeOnVpnRevoked(
        _env: JNIEnv,
        _class: JClass,
    ) {
        if let Some(holder) = GLOBAL_RUNTIME.get() {
            let app = holder.app.clone();
            holder.rt_handle.spawn(async move {
                app.push_log("Android VPN revoked or stopped externally.");
                let _ = disconnect_vpn_inner(&app).await;
            });
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_shindesk_vpn_NativeCore_nativeShutdown(
        _env: JNIEnv,
        _class: JClass,
    ) {
        if let Some(holder) = GLOBAL_RUNTIME.get() {
            holder.app.cleanup.force_cleanup_sync();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::api::{constant_time_eq, pick_best_server, prune_dangling_last_server};
    use super::engine::*;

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
    }

    #[test]
    fn pick_best_server_prefers_gemini_ok_and_fav() {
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
    }
}
