//! Keyboard layout query & switch helper via Conchy WM IPC (`$CONCHY_SOCKET`),
//! with fallback tracking from Wayland XKB group index.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use serde::Deserialize;

#[derive(Debug, Default, Clone)]
pub struct LayoutTracker {
    pub names: Vec<String>,
    pub current_idx: usize,
}

#[derive(Deserialize)]
struct IpLayouts {
    names: Vec<String>,
    current_idx: u8,
}

impl LayoutTracker {
    pub fn short_label(&self) -> String {
        if let Some(name) = self.names.get(self.current_idx) {
            return shorten_layout_name(name);
        }
        if self.names.is_empty() && self.current_idx == 0 {
            return "US".to_owned();
        }
        format!("L{}", self.current_idx + 1)
    }

    pub fn refresh_from_wm(&mut self) -> bool {
        let Some(sock) = conchy_socket_path() else {
            return false;
        };
        let Ok(stream) = UnixStream::connect(&sock) else {
            return false;
        };
        let mut reader = BufReader::new(stream);
        if reader
            .get_mut()
            .write_all(b"\"KeyboardLayouts\"\n")
            .is_err()
        {
            return false;
        }
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return false;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
            if let Some(kl) = v.get("Ok").and_then(|o| o.get("KeyboardLayouts")) {
                if let Ok(parsed) = serde_json::from_value::<IpLayouts>(kl.clone()) {
                    let changed = self.names != parsed.names
                        || self.current_idx != parsed.current_idx as usize;
                    self.names = parsed.names;
                    self.current_idx = parsed.current_idx as usize;
                    return changed;
                }
            }
        }
        false
    }

    pub fn switch_next(&mut self) -> bool {
        if let Some(sock) = conchy_socket_path() {
            if let Ok(mut stream) = UnixStream::connect(&sock) {
                let req = r#"{"Action":{"SwitchLayout":{"layout":"Next"}}}"#;
                let _ = stream.write_all(req.as_bytes());
                let _ = stream.write_all(b"\n");
                let mut line = String::new();
                let mut reader = BufReader::new(stream);
                let _ = reader.read_line(&mut line);
                if self.refresh_from_wm() {
                    return true;
                }
            }
        }
        if !self.names.is_empty() {
            self.current_idx = (self.current_idx + 1) % self.names.len();
            return true;
        }
        false
    }

    pub fn set_group(&mut self, group: u32) -> bool {
        let idx = group as usize;
        if self.current_idx != idx {
            self.current_idx = idx;
            self.refresh_from_wm();
            true
        } else {
            false
        }
    }
}

fn conchy_socket_path() -> Option<String> {
    std::env::var("CONCHY_SOCKET")
        .or_else(|_| std::env::var("NIRI_SOCKET"))
        .ok()
        .filter(|s| !s.is_empty())
}

pub fn shorten_layout_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.contains("russian") || lower == "ru" {
        "RU".to_owned()
    } else if lower.contains("english") || lower == "us" {
        "US".to_owned()
    } else if lower.contains("german") || lower == "de" {
        "DE".to_owned()
    } else if lower.contains("french") || lower == "fr" {
        "FR".to_owned()
    } else {
        let short: String = name.chars().take(4).collect();
        if short.is_empty() {
            "US".to_owned()
        } else {
            short.to_uppercase()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortens_common_xkb_layout_names() {
        assert_eq!(shorten_layout_name("English (US)"), "US");
        assert_eq!(shorten_layout_name("Russian"), "RU");
        assert_eq!(shorten_layout_name("German"), "DE");
        assert_eq!(shorten_layout_name("Japanese"), "JAPA");
    }
}
