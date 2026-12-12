//! The desktop window for maid. It does three things and nothing else:
//!
//! 1. starts `python -m maid gui` (the same loopback server `maid gui` runs in a terminal) and reads
//!    the address it prints;
//! 2. shows that address in the system web view, and refuses to let the view go anywhere else;
//! 3. offers native "open" dialogs, whose only effect is to hand the chosen path to the page.
//!
//! The page gets no channel into this process: no Tauri commands are defined, the global API is
//! off, and no capability names the page's origin. Everything a hostile sample could put on the
//! page therefore has exactly the powers it has in a browser tab, which docs/GUI.md lists.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::Duration;

use tauri::menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem, SubmenuBuilder};
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
use url::Url;

/// The running `maid gui` and the address it serves, token fragment removed.
struct Server {
    child: Mutex<Option<Child>>,
    base: Url,
}

/// Where to find a Python that has maid: `$MAID_PYTHON`, then the one packed into the app
/// (the .dmg and the AppImage carry one), then `python3` on the PATH (the Arch package).
fn pythons(app: &AppHandle) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Some(p) = std::env::var_os("MAID_PYTHON") {
        found.push(PathBuf::from(p));
    }
    if let Ok(res) = app.path().resource_dir() {
        let packed = res.join("python-dist").join("bin").join("python3");
        if packed.is_file() {
            found.push(packed);
        }
    }
    found.push(PathBuf::from("python3"));
    found
}

/// Start `PYTHON -m maid gui --port 0` and wait for the one line that carries the address.
fn start_server(python: &PathBuf) -> Result<(Child, Url), String> {
    let mut child = Command::new(python)
        .args(["-m", "maid", "gui", "--port", "0"])
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", python.display()))?;
    let out = child.stdout.take().ok_or("no output from maid")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                if let Some(url) = address_in(&line) {
                    return Ok((child, url));
                }
            }
            Err(_) => {
                let gone = matches!(child.try_wait(), Ok(Some(_)));
                if gone || std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let mut why = String::new();
                    if let Some(mut err) = child.stderr.take() {
                        let _ = err.read_to_string(&mut why);
                    }
                    let _ = child.wait();
                    let why = why.trim();
                    return Err(format!(
                        "{} -m maid gui did not start{}",
                        python.display(),
                        if why.is_empty() { String::new() } else { format!(":\n{}", tail(why, 600)) }
                    ));
                }
            }
        }
    }
}

fn tail(s: &str, n: usize) -> &str {
    let mut at = s.len().saturating_sub(n);
    while !s.is_char_boundary(at) {
        at += 1;
    }
    &s[at..]
}

/// The address in maid's "maid gui: open http://127.0.0.1:PORT/#t=TOKEN" line. Only a plain http
/// loopback address with a port and a token is accepted.
fn address_in(line: &str) -> Option<Url> {
    let word = line.split_whitespace().find(|w| w.starts_with("http://"))?;
    let url = Url::parse(word).ok()?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1"));
    let token = url.fragment().is_some_and(|f| f.starts_with("t=") && f.len() > 10);
    (url.scheme() == "http" && loopback && url.port().is_some() && token).then_some(url)
}

/// True for a page of our own server: same scheme, host and port. Everything else is refused, so a
/// link in a report (or text that manages to look like one) cannot take the window off this machine.
fn same_origin(base: &Url, to: &Url) -> bool {
    to.scheme() == base.scheme() && to.host_str() == base.host_str() && to.port() == base.port()
}

/// Send the page to `#/?KEY=PATH`. The page reads it exactly as if the path had been typed.
fn hand_over(app: &AppHandle, key: &str, path: &std::path::Path) {
    let (Some(server), Some(window)) = (app.try_state::<Server>(), app.get_webview_window("main")) else {
        return;
    };
    let Some(path) = path.to_str() else { return };
    let mut to = server.base.clone();
    let query: String = url::form_urlencoded::Serializer::new(String::new()).append_pair(key, path).finish();
    // a counter-free way to make the same file pickable twice: the query carries the time
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    to.set_fragment(Some(&format!("/?{query}&at={stamp}")));
    let _ = window.navigate(to);
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let handle = app.handle().clone();
            let mut errors = Vec::new();
            let mut started = None;
            for python in pythons(&handle) {
                match start_server(&python) {
                    Ok(ok) => {
                        started = Some(ok);
                        break;
                    }
                    Err(e) => errors.push(e),
                }
            }
            let Some((child, address)) = started else {
                handle
                    .dialog()
                    .message(format!(
                        "maid could not start its local server.\n\n{}\n\nInstall maid for that Python (pip install maid) or set MAID_PYTHON to one that has it.",
                        errors.join("\n\n")
                    ))
                    .kind(MessageDialogKind::Error)
                    .title("maid")
                    .blocking_show();
                std::process::exit(1);
            };
            let mut base = address.clone();
            base.set_fragment(None);
            app.manage(Server { child: Mutex::new(Some(child)), base: base.clone() });

            let open_file = MenuItemBuilder::with_id("open-file", "Analyse a Program…").accelerator("CmdOrCtrl+O").build(app)?;
            let open_run = MenuItemBuilder::with_id("open-run", "Open a Run Folder…").accelerator("CmdOrCtrl+Shift+O").build(app)?;
            let file = SubmenuBuilder::new(app, "File")
                .item(&open_file)
                .item(&open_run)
                .separator()
                .item(&PredefinedMenuItem::quit(app, None)?)
                .build()?;
            let edit = SubmenuBuilder::new(app, "Edit").copy().select_all().build()?;
            let menu = MenuBuilder::new(app).item(&file).item(&edit).build()?;
            app.set_menu(menu)?;
            app.on_menu_event(|app, event| {
                let app = app.clone();
                match event.id().as_ref() {
                    "open-file" => {
                        let to = app.clone();
                        app.dialog().file().set_title("Analyse a program").pick_file(move |picked| {
                            if let Some(path) = picked.and_then(|p| p.into_path().ok()) {
                                hand_over(&to, "file", &path);
                            }
                        });
                    }
                    "open-run" => {
                        let to = app.clone();
                        app.dialog().file().set_title("Open a run folder").pick_folder(move |picked| {
                            if let Some(path) = picked.and_then(|p| p.into_path().ok()) {
                                hand_over(&to, "run", &path);
                            }
                        });
                    }
                    _ => {}
                }
            });

            let guard = base.clone();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(address))
                .title("maid")
                .inner_size(1280.0, 860.0)
                .min_inner_size(900.0, 600.0)
                .on_navigation(move |to| same_origin(&guard, to))
                .build()?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("maid's window could not be built");

    app.run(|app, event| {
        if let RunEvent::Exit = event {
            // Stop the server. Runs it started are their own sessions: they keep going and stay
            // resumable, exactly as when `maid gui` is stopped with Ctrl-C.
            if let Some(server) = app.try_state::<Server>() {
                if let Some(mut child) = server.child.lock().ok().and_then(|mut c| c.take()) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_loopback_address_with_a_token_is_taken() {
        let ok = address_in("maid gui: open http://127.0.0.1:41873/#t=abcdefghijklmnop").unwrap();
        assert_eq!(ok.port(), Some(41873));
        for bad in [
            "maid gui: open http://127.0.0.1:41873/",
            "maid gui: open http://example.com:80/#t=abcdefghijklmnop",
            "maid gui: open https://127.0.0.1:41873/#t=abcdefghijklmnop",
            "maid gui: open http://127.0.0.1/#t=abcdefghijklmnop",
            "maid gui: open http://127.0.0.1.example.com:41873/#t=abcdefghijklmnop",
            "(only this machine can reach it; Ctrl-C stops it)",
        ] {
            assert!(address_in(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_window_stays_on_the_server() {
        let base = Url::parse("http://127.0.0.1:41873/").unwrap();
        assert!(same_origin(&base, &Url::parse("http://127.0.0.1:41873/#/run/abc").unwrap()));
        for bad in ["http://127.0.0.1:41874/", "http://localhost:41873/", "https://127.0.0.1:41873/", "http://example.com/", "file:///etc/passwd"] {
            assert!(!same_origin(&base, &Url::parse(bad).unwrap()), "{bad}");
        }
    }
}
