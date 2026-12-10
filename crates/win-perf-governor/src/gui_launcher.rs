#![cfg_attr(windows, windows_subsystem = "windows")]
//! `win-perf-governor-gui.exe` — Zero-Console Desktop Launcher for WinPerfGovernor.
//!
//! Ensures `win-perf-governor.exe --daemon` is running silently on `127.0.0.1:10905` and opens
//! the Tactical Performance Dashboard (`http://127.0.0.1:10905/ui`).

use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

const CONTROL_ADDR: &str = "127.0.0.1:10905";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn is_listening() -> bool {
    let Ok(addr) = CONTROL_ADDR.parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok()
}

fn ensure_daemon() -> bool {
    if is_listening() {
        return true;
    }
    if let Ok(self_exe) = std::env::current_exe() {
        if let Some(dir) = self_exe.parent() {
            let daemon_exe = dir.join("win-perf-governor.exe");
            if daemon_exe.is_file() {
                let mut cmd = Command::new(daemon_exe);
                cmd.args(["--daemon", "--listen", CONTROL_ADDR, "--interval-secs", "90"]);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
                let _ = cmd.spawn();
            }
        }
    }
    let deadline = Instant::now() + Duration::from_millis(2000);
    while Instant::now() < deadline {
        if is_listening() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    false
}

fn main() {
    if ensure_daemon() {
        let url = format!("http://{CONTROL_ADDR}/ui");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let _ = Command::new("cmd.exe")
                .args(["/C", "start", "", &url])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
    }
}
