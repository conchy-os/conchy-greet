//! User and Wayland session discovery (`/etc/passwd`, `/usr/share/wayland-sessions`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use conchy_lock_ui::load_avatar_from_path;
use tiny_skia::Pixmap;

#[derive(Clone)]
pub struct UserEntry {
    pub username: String,
    pub display_name: String,
    pub uid: u32,
    #[allow(dead_code)]
    pub home: PathBuf,
    pub avatar: Option<Pixmap>,
}

impl UserEntry {
    pub fn label(&self) -> &str {
        if self.display_name.is_empty() {
            &self.username
        } else {
            &self.display_name
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEntry {
    pub id: String,
    pub name: String,
    pub exec: String,
    pub cmd: Vec<String>,
    pub desktop_names: Vec<String>,
}

/// Discovers interactive local human accounts (`uid >= 1000 && uid < 65534` with valid shell).
pub fn list_users_from(passwd_path: &Path) -> Vec<UserEntry> {
    let Ok(raw) = fs::read_to_string(passwd_path) else {
        return Vec::new();
    };
    let mut users = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() < 7 {
            continue;
        }
        let Ok(uid) = cols[2].parse::<u32>() else {
            continue;
        };
        if !(1000..65534).contains(&uid) {
            continue;
        }
        let shell = cols[6].trim();
        if shell.is_empty()
            || shell.ends_with("/nologin")
            || shell.ends_with("/false")
            || shell.ends_with("/sync")
            || shell.ends_with("/halt")
            || shell.ends_with("/shutdown")
        {
            continue;
        }
        let username = cols[0].trim().to_owned();
        if username.is_empty() {
            continue;
        }
        let gecos = cols[4].split(',').next().unwrap_or("").trim().to_owned();
        let home = PathBuf::from(cols[5].trim());
        let avatar = load_avatar_from_path(&home.join(".face"));
        users.push(UserEntry {
            username,
            display_name: gecos,
            uid,
            home,
            avatar,
        });
    }
    users.sort_by(|a, b| a.uid.cmp(&b.uid).then(a.username.cmp(&b.username)));
    users
}

pub fn list_users() -> Vec<UserEntry> {
    let mut users = list_users_from(Path::new("/etc/passwd"));
    if users.is_empty() {
        let username = std::env::var("USER")
            .or_else(|_| std::env::var("LOGNAME"))
            .unwrap_or_else(|_| "user".to_owned());
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        let avatar = load_avatar_from_path(&home.join(".face"));
        users.push(UserEntry {
            display_name: username.clone(),
            username,
            uid: 1000,
            home,
            avatar,
        });
    }
    users
}

/// Default directories scanned for `.desktop` Wayland sessions.
pub fn wayland_session_dirs() -> Vec<PathBuf> {
    if let Some(raw) = std::env::var_os("CONCHY_WAYLAND_SESSIONS_DIRS").filter(|v| !v.is_empty()) {
        return std::env::split_paths(&raw).collect();
    }
    vec![
        PathBuf::from("/etc/wayland-sessions"),
        PathBuf::from("/usr/local/share/wayland-sessions"),
        PathBuf::from("/usr/share/wayland-sessions"),
    ]
}

/// Scans `dirs` for valid `.desktop` Wayland session entries, putting Conchy OS first.
pub fn list_sessions_from(dirs: &[PathBuf]) -> Vec<SessionEntry> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let mut seen_ids = HashSet::new();
    let mut sessions = Vec::new();

    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("desktop"))
            .collect();
        files.sort();

        for path in files {
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !seen_ids.insert(id.to_owned()) {
                continue;
            }
            if let Some(entry) = parse_desktop_session(id, &path, &path_var) {
                sessions.push(entry);
            }
        }
    }

    sessions.sort_by(|a, b| {
        let a_conchy = a.id.to_ascii_lowercase().contains("conchy")
            || a.name.to_ascii_lowercase().contains("conchy");
        let b_conchy = b.id.to_ascii_lowercase().contains("conchy")
            || b.name.to_ascii_lowercase().contains("conchy");
        b_conchy
            .cmp(&a_conchy)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.id.cmp(&b.id))
    });
    sessions
}

pub fn list_sessions() -> Vec<SessionEntry> {
    let mut found = list_sessions_from(&wayland_session_dirs());
    if found.is_empty() {
        found.push(SessionEntry {
            id: "conchy".to_owned(),
            name: "Conchy OS".to_owned(),
            exec: "conchy-session".to_owned(),
            cmd: vec!["conchy-session".to_owned()],
            desktop_names: vec!["conchy".to_owned()],
        });
    }
    found
}

fn parse_desktop_session(
    id: &str,
    path: &Path,
    path_var: &std::ffi::OsStr,
) -> Option<SessionEntry> {
    let raw = fs::read_to_string(path).ok()?;
    let mut in_entry = false;
    let mut name = None;
    let mut exec = None;
    let mut try_exec = None;
    let mut hidden = false;
    let mut no_display = false;
    let mut desktop_names = Vec::new();

    for line in raw.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "Name" => name = Some(val.to_owned()),
            "Exec" => exec = Some(val.to_owned()),
            "TryExec" => try_exec = Some(val.to_owned()),
            "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
            "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
            "DesktopNames" => {
                desktop_names = val
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            _ => {}
        }
    }

    if hidden || no_display {
        return None;
    }
    if let Some(bin) = try_exec.as_deref().filter(|s| !s.is_empty()) {
        if !command_exists(bin, path_var) {
            return None;
        }
    }

    let exec_str = exec?;
    let cmd = split_exec(&exec_str);
    if cmd.is_empty() {
        return None;
    }

    Some(SessionEntry {
        id: id.to_owned(),
        name: name.unwrap_or_else(|| id.to_owned()),
        exec: exec_str,
        cmd,
        desktop_names,
    })
}

fn command_exists(bin: &str, path_var: &std::ffi::OsStr) -> bool {
    let p = Path::new(bin);
    if p.is_absolute() {
        return p.is_file();
    }
    std::env::split_paths(path_var).any(|dir| dir.join(p).is_file())
}

/// Splits a Desktop Entry `Exec=` value cleanly and strips `%` field placeholders.
pub fn split_exec(exec: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = exec.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            Some(_) => cur.push(c),
            None => match c {
                '\'' | '"' => {
                    in_token = true;
                    quote = Some(c);
                }
                '\\' => {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        push_arg(&mut out, &mut cur);
                        in_token = false;
                    }
                }
                _ => {
                    in_token = true;
                    cur.push(c);
                }
            },
        }
    }
    if in_token {
        push_arg(&mut out, &mut cur);
    }
    out
}

fn push_arg(out: &mut Vec<String>, cur: &mut String) {
    let token = std::mem::take(cur);
    let is_field_code =
        token.len() == 2 && token.starts_with('%') && token.as_bytes()[1].is_ascii_alphabetic();
    if !is_field_code {
        out.push(token);
    }
}

/// Builds environment overrides passed to `greetd` `start_session`.
pub fn build_session_env(session: &SessionEntry) -> Vec<String> {
    let mut env = vec!["XDG_SESSION_TYPE=wayland".to_owned()];
    let desktop = if !session.desktop_names.is_empty() {
        session.desktop_names.join(":")
    } else if session.id.to_ascii_lowercase().contains("conchy") {
        "conchy".to_owned()
    } else {
        session.id.clone()
    };
    if !desktop.is_empty() {
        env.push(format!("XDG_CURRENT_DESKTOP={desktop}"));
        env.push(format!(
            "XDG_SESSION_DESKTOP={}",
            desktop.split(':').next().unwrap_or(&desktop)
        ));
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd_filtering_system_and_nologin_users() {
        let dir = tempfile::tempdir().unwrap();
        let passwd = dir.path().join("passwd");
        fs::write(
            &passwd,
            "\
root:x:0:0:root:/root:/bin/bash
nobody:x:65534:65534:Kernel Overflow User:/:/sbin/nologin
_greeter:x:998:998:Greeter:/var/lib/greetd:/sbin/nologin
alice:x:1000:1000:Alice Example,,,:/home/alice:/bin/zsh
svc:x:1001:1001:Service:/var/empty:/usr/bin/nologin
bob:x:1002:1002::/home/bob:/bin/bash
",
        )
        .unwrap();

        let users = list_users_from(&passwd);
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].username, "alice");
        assert_eq!(users[0].label(), "Alice Example");
        assert_eq!(users[1].username, "bob");
        assert_eq!(users[1].label(), "bob");
    }

    #[test]
    fn scans_wayland_sessions_with_conchy_prioritized() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("conchy-session"), "").unwrap();

        let sessions_dir = dir.path().join("wayland-sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        fs::write(
            sessions_dir.join("sway.desktop"),
            "[Desktop Entry]\nName=Sway\nExec=sway --unsupported-gpu %u\nDesktopNames=sway\n",
        )
        .unwrap();
        fs::write(
            sessions_dir.join("conchy.desktop"),
            "[Desktop Entry]\nName=Conchy OS\nExec=/bin/sh -c \"exec conchy-session\"\nTryExec=conchy-session\nDesktopNames=conchy\n",
        )
        .unwrap();
        fs::write(
            sessions_dir.join("hidden.desktop"),
            "[Desktop Entry]\nName=Hidden\nExec=foo\nNoDisplay=true\n",
        )
        .unwrap();

        let mut env_guard_dirs = vec![sessions_dir];
        let old_path = std::env::var_os("PATH");
        // Verify parsing works when TryExec resolves cleanly against bin_dir.
        let path_val = std::ffi::OsString::from(bin_dir.as_os_str());
        let parsed = parse_desktop_session(
            "conchy",
            &env_guard_dirs[0].join("conchy.desktop"),
            &path_val,
        )
        .unwrap();
        assert_eq!(parsed.cmd, vec!["/bin/sh", "-c", "exec conchy-session"]);

        let missing_tryexec = parse_desktop_session(
            "conchy",
            &env_guard_dirs[0].join("conchy.desktop"),
            std::ffi::OsStr::new("/nonexistent"),
        );
        assert!(missing_tryexec.is_none());

        // Drop TryExec on test conchy copy and check sort priority.
        fs::write(
            env_guard_dirs[0].join("conchy.desktop"),
            "[Desktop Entry]\nName=Conchy OS\nExec=conchy-session\nDesktopNames=conchy\n",
        )
        .unwrap();
        let all = list_sessions_from(&env_guard_dirs);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, "conchy");
        assert_eq!(all[1].id, "sway");
        assert_eq!(all[1].cmd, vec!["sway", "--unsupported-gpu"]);

        let _ = (old_path, &mut env_guard_dirs);
    }
}
