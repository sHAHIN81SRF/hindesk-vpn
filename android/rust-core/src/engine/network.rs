use std::collections::HashSet;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use super::{NEXT_PORT, RESERVED_PORTS};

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

pub fn kill_pid_sync(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .status();
    }
}
