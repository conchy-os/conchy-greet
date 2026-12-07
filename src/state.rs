//! Persists last selected user and Wayland session in KDL.

use std::fs;
use std::path::{Path, PathBuf};

use kdl::{KdlDocument, KdlEntry, KdlNode, KdlValue};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GreeterState {
    pub last_user: Option<String>,
    pub last_session: Option<String>,
}

pub fn default_state_path() -> PathBuf {
    if let Some(p) = std::env::var_os("CONCHY_GREET_STATE_FILE").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(state_home) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(state_home).join("conchy-greet/state.kdl");
    }
    let var_lib = PathBuf::from("/var/lib/conchy-greet");
    if var_lib.is_dir() {
        return var_lib.join("state.kdl");
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".local/state/conchy-greet/state.kdl")
}

pub fn load_state(path: &Path) -> GreeterState {
    let Ok(raw) = fs::read_to_string(path) else {
        return GreeterState::default();
    };
    let Ok(doc) = raw.parse::<KdlDocument>() else {
        return GreeterState::default();
    };
    let arg_str = |key: &str| {
        doc.get_arg(key)
            .and_then(KdlValue::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    GreeterState {
        last_user: arg_str("last-user"),
        last_session: arg_str("last-session"),
    }
}

/// Best-effort atomic save; never fails login if the filesystem is read-only (e.g. Live ISO).
pub fn save_state(path: &Path, state: &GreeterState) {
    let mut doc = KdlDocument::new();
    if let Some(user) = state.last_user.as_deref().filter(|s| !s.is_empty()) {
        let mut node = KdlNode::new("last-user");
        node.push(KdlEntry::new(KdlValue::String(user.to_owned())));
        doc.nodes_mut().push(node);
    }
    if let Some(session) = state.last_session.as_deref().filter(|s| !s.is_empty()) {
        let mut node = KdlNode::new("last-session");
        node.push(KdlEntry::new(KdlValue::String(session.to_owned())));
        doc.nodes_mut().push(node);
    }
    let Some(parent) = path.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let tmp = path.with_extension("kdl.tmp");
    if fs::write(&tmp, doc.to_string()).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_greeter_state_in_kdl() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.kdl");
        assert_eq!(load_state(&path), GreeterState::default());

        let state = GreeterState {
            last_user: Some("alice".to_owned()),
            last_session: Some("conchy".to_owned()),
        };
        save_state(&path, &state);
        assert_eq!(load_state(&path), state);
    }
}
