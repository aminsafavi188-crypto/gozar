//! MultiVPN privileged Linux helper daemon.
//!
//! Runs as root (systemd: `infra/multivpn-daemon.service`) and owns the
//! parts that need privileges:
//! - spawning sing-box in TUN mode (`start` / `stop` / `status`)
//! - the nftables kill-switch (`apply_kill_switch` / `remove_kill_switch`)
//!
//! Protocol: newline-delimited JSON over a Unix socket
//! (`$MULTIVPN_DAEMON_SOCK`, default `/run/multivpn/multivpn.sock`).
//! One request per connection; one JSON-line response.
//!
//! The GUI and `vpn-core` never run as root — they only talk to this
//! daemon. Sending `start` with a config that lacks a TUN inbound works
//! too (used for unprivileged protocol testing).

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

#[path = "../../vpn-core/src/lantern_h2.rs"]
mod lantern_h2;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const TUN_IFACE: &str = "singtun0";

struct State {
    child: Mutex<Option<Child>>,
    generic: Mutex<Option<Child>>,
}

fn privileged() -> bool {
    // Parse euid from /proc/self/status (no libc dependency).
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                // Uid: real effective saved fs
                let fields: Vec<&str> = rest.split_whitespace().collect();
                if let Some(euid) = fields.get(1) {
                    return *euid == "0";
                }
            }
        }
    }
    false
}

fn nft(args: &[&str]) -> Result<(), String> {
    let out = Command::new("nft")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run nft: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn apply_kill_switch() -> Result<(), String> {
    if !privileged() {
        return Err("kill-switch requires root".into());
    }
    // Idempotent-ish: drop any previous table first (ignore errors).
    let _ = nft(&["delete", "table", "inet", "multivpn"]);
    nft(&["add", "table", "inet", "multivpn"])?;
    nft(&[
        "add",
        "chain",
        "inet",
        "multivpn",
        "output",
        "{ type route hook output priority -100; policy drop; }",
    ])?;
    // Loopback and the tunnel interface always pass.
    nft(&["add", "rule", "inet", "multivpn", "output", "oifname", "\"lo\"", "accept"])?;
    nft(&[
        "add",
        "rule",
        "inet",
        "multivpn",
        "output",
        "oifname",
        &format!("\"{TUN_IFACE}\""),
        "accept",
    ])?;
    // The daemon's own child (sing-box as root, uid 0) must bypass.
    nft(&["add", "rule", "inet", "multivpn", "output", "meta", "skuid", "0", "accept"])?;
    Ok(())
}

fn remove_kill_switch() -> Result<(), String> {
    if !privileged() {
        return Err("kill-switch requires root".into());
    }
    nft(&["delete", "table", "inet", "multivpn"])
}

/// Daemon-owned runtime directory. The daemon runs with a restricted
/// capability bounding set (no CAP_DAC_OVERRIDE), so it cannot create
/// files inside user-owned dirs such as /tmp/multivpn-singbox. Logs and
/// the effective sing-box working dir therefore live here.
fn run_dir() -> PathBuf {
    let dir = PathBuf::from("/run/multivpn");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn handle(state: &State, req: &serde_json::Value) -> serde_json::Value {
    let cmd = req.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
    match cmd {
        "ping" => serde_json::json!({
            "ok": true,
            "version": VERSION,
            "privileged": privileged(),
        }),
        "start" => start_child(state, req),
        "stop" => {
            stop_child(state);
            let _ = remove_kill_switch();
            serde_json::json!({"ok": true})
        }
        "spawn_generic" => spawn_generic(state, req),
        "stop_generic" => {
            stop_slot(&state.generic);
            serde_json::json!({"ok": true})
        }
        "status_generic" => {
            serde_json::json!({"ok": true, "running": slot_running(&state.generic)})
        }
        // Relay one HTTP/2 request to lanternd's Unix socket. Running as root
        // makes lanternd's peer-credential check pass (the GUI runs as the
        // desktop user, which lanternd rejects unless it is detected as admin).
        "lantern_ipc" => {
            let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
            let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("/vpn/status");
            let body = req.get("body").and_then(|v| v.as_str());
            let timeout = req
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(20);
            let sock = std::env::var("LANTERND_SOCK")
                .unwrap_or_else(|_| "/var/run/lantern/lanternd.sock".to_string());
            match lantern_h2::request(&sock, method, path, body, timeout) {
                Ok(raw) => serde_json::json!({"ok": true, "body": raw}),
                Err(e) => serde_json::json!({"ok": false, "error": e}),
            }
        }
        "status" => {
            let running = child_running(state);
            serde_json::json!({"ok": true, "running": running})
        }
        "apply_kill_switch" => match apply_kill_switch() {
            Ok(()) => serde_json::json!({"ok": true}),
            Err(e) => serde_json::json!({"ok": false, "error": e}),
        },
        "remove_kill_switch" => match remove_kill_switch() {
            Ok(()) => serde_json::json!({"ok": true}),
            Err(e) => serde_json::json!({"ok": false, "error": e}),
        },
        other => serde_json::json!({"ok": false, "error": format!("unknown cmd: {other}")}),
    }
}

fn child_running(state: &State) -> bool {
    let mut guard = state.child.lock().unwrap();
    match guard.as_mut() {
        Some(child) => match child.try_wait() {
            Ok(None) => true,
            _ => {
                *guard = None;
                false
            }
        },
        None => false,
    }
}

/// Remove leftover sing-box TUN routing state from a crashed run:
/// rules/tables whose routes point at singtun0, plus the (now stale)
/// singtun0 device itself. Without this the next sing-box start dies
/// with "add route 0: file exists".
fn cleanup_tun_leftovers() {
    let _ = Command::new("ip").args(["link", "delete", "singtun0"]).output();
    let rules = match Command::new("ip").args(["rule", "show"]).output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => return,
    };
    let mut tables: Vec<String> = Vec::new();
    for line in rules.lines() {
        if let Some(pos) = line.rfind("lookup ") {
            let table = line[pos + "lookup ".len()..].trim();
            if !table.is_empty()
                && table != "local"
                && table != "main"
                && table != "default"
                && !tables.contains(&table.to_string())
            {
                tables.push(table.to_string());
            }
        }
    }
    for table in tables {
        let routes = Command::new("ip")
            .args(["route", "show", "table", &table])
            .output();
        let has_tun = routes
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("singtun0"))
            .unwrap_or(false);
        if has_tun {
            loop {
                let out = Command::new("ip")
                    .args(["rule", "del", "lookup", &table])
                    .output();
                match out {
                    Ok(o) if o.status.success() => continue,
                    _ => break,
                }
            }
            let _ = Command::new("ip")
                .args(["route", "flush", "table", &table])
                .output();
        }
    }
}

fn start_child(state: &State, req: &serde_json::Value) -> serde_json::Value {
    let get = |k: &str| req.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let binary = get("binary");
    let config = get("config");
    let workdir = get("workdir");
    if binary.is_empty() || config.is_empty() {
        return serde_json::json!({"ok": false, "error": "binary and config are required"});
    }
    stop_child(state);
    cleanup_tun_leftovers();

    // Copy the client config into the daemon-owned run dir and spawn
    // sing-box there: as root-without-DAC-override we cannot create its
    // log/cache files inside the user-owned workdir.
    let sb_work = run_dir().join("sb-work");
    let _ = std::fs::create_dir_all(&sb_work);
    let daemon_config = sb_work.join("config.json");
    match std::fs::read(&config).and_then(|bytes| std::fs::write(&daemon_config, bytes)) {
        Ok(()) => {}
        Err(e) => {
            return serde_json::json!({"ok": false, "error": format!("config copy: {e}")})
        }
    }
    let log_path = run_dir().join("sing-box.log");
    let log_file = match File::create(&log_path) {
        Ok(f) => f,
        Err(e) => return serde_json::json!({"ok": false, "error": format!("log file: {e}")}),
    };
    let log_err = match log_file.try_clone() {
        Ok(f) => f,
        Err(e) => return serde_json::json!({"ok": false, "error": format!("log clone: {e}")}),
    };
    let mut cmd = Command::new(&binary);
    cmd.args(["run", "-c", &daemon_config.to_string_lossy().into_owned()]);
    cmd.args(["-D", &sb_work.to_string_lossy().into_owned()]);
    if req.get("kill_switch").and_then(|v| v.as_bool()).unwrap_or(false) {
        if let Err(e) = apply_kill_switch() {
            return serde_json::json!({"ok": false, "error": format!("kill-switch: {e}")});
        }
    }
    match cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
    {
        Ok(child) => {
            let pid = child.id();
            *state.child.lock().unwrap() = Some(child);
            serde_json::json!({"ok": true, "pid": pid})
        }
        Err(e) => {
            // Don't leave the machine offline if the tunnel never started.
            let _ = remove_kill_switch();
            serde_json::json!({"ok": false, "error": format!("spawn: {e}")})
        }
    }
}

fn stop_child(state: &State) {
    let mut guard = state.child.lock().unwrap();
    if let Some(mut child) = guard.take() {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .output();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                _ if std::time::Instant::now() > deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        }
    }
}


fn slot_running(slot: &Mutex<Option<Child>>) -> bool {
    let mut guard = slot.lock().unwrap();
    match guard.as_mut() {
        Some(child) => match child.try_wait() {
            Ok(None) => true,
            _ => {
                *guard = None;
                false
            }
        },
        None => false,
    }
}

fn stop_slot(slot: &Mutex<Option<Child>>) {
    let mut guard = slot.lock().unwrap();
    if let Some(mut child) = guard.take() {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .output();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                _ if std::time::Instant::now() > deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        }
    }
}

fn spawn_generic(state: &State, req: &serde_json::Value) -> serde_json::Value {
    let binary = req.get("binary").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let workdir = req.get("workdir").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let log_name = req.get("log_name").and_then(|v| v.as_str()).unwrap_or("generic.log").to_string();
    let args: Vec<String> = req
        .get("args")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    if binary.is_empty() {
        return serde_json::json!({"ok": false, "error": "binary is required"});
    }
    // lanternd binds /var/run/lantern/lanternd.sock and does not create the dir.
    let _ = std::fs::create_dir_all("/var/run/lantern");
    if slot_running(&state.generic) {
        return serde_json::json!({"ok": true, "pid": 0, "already_running": true});
    }
    let log_path = if privileged() {
        let p = run_dir().join(&log_name);
        p
    } else if workdir.is_empty() {
        PathBuf::from(&log_name)
    } else {
        PathBuf::from(&workdir).join(&log_name)
    };
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let log_file = match File::create(&log_path) {
        Ok(f) => f,
        Err(e) => return serde_json::json!({"ok": false, "error": format!("log file: {e}")}),
    };
    let log_err = match log_file.try_clone() {
        Ok(f) => f,
        Err(e) => return serde_json::json!({"ok": false, "error": format!("log clone: {e}")}),
    };
    let mut cmd = Command::new(&binary);
    cmd.args(&args);
    if !workdir.is_empty() {
        cmd.current_dir(&workdir);
    }
    match cmd.stdin(Stdio::null()).stdout(Stdio::from(log_file)).stderr(Stdio::from(log_err)).spawn() {
        Ok(child) => {
            let pid = child.id();
            *state.generic.lock().unwrap() = Some(child);
            serde_json::json!({"ok": true, "pid": pid})
        }
        Err(e) => serde_json::json!({"ok": false, "error": format!("spawn: {e}")}),
    }
}

fn serve_conn(state: &State, mut stream: UnixStream) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }
    let req: serde_json::Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(stream, "{}", serde_json::json!({"ok": false, "error": format!("bad json: {e}")}));
            return;
        }
    };
    let resp = handle(state, &req);
    let _ = writeln!(stream, "{resp}");
}

fn main() {
    let sock = std::env::var("MULTIVPN_DAEMON_SOCK")
        .unwrap_or_else(|_| "/run/multivpn/multivpn.sock".to_string());
    let path = PathBuf::from(&sock);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&path);
    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("linux-daemon: cannot bind {sock}: {e}");
            std::process::exit(1);
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666));
    }
    println!(
        "linux-daemon {VERSION} listening on {sock} (privileged={})",
        privileged()
    );
    let state = std::sync::Arc::new(State {
        child: Mutex::new(None),
        generic: Mutex::new(None),
    });
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let state_ref = std::sync::Arc::clone(&state);
                // Detached per connection: a long lantern_ipc call (e.g.
                // /vpn/connect can block for many seconds) must not block
                // status polls or other daemon commands.
                std::thread::spawn(move || serve_conn(&state_ref, stream));
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
}
