//! System power actions via elogind (`org.freedesktop.login1.Manager`).

use anyhow::{Context, Result};
use zbus::blocking::Connection;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    PowerOff,
    Reboot,
}

impl PowerAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::PowerOff => "Shut Down",
            Self::Reboot => "Reboot",
        }
    }
}

/// Calls `PowerOff(false)` or `Reboot(false)` on the given D-Bus connection.
pub fn call_login1(conn: &Connection, action: PowerAction) -> Result<()> {
    let method = match action {
        PowerAction::PowerOff => "PowerOff",
        PowerAction::Reboot => "Reboot",
    };
    let proxy = zbus::blocking::Proxy::new(
        conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .context("failed to open org.freedesktop.login1 proxy")?;
    proxy
        .call_method(method, &(false,))
        .with_context(|| format!("org.freedesktop.login1.Manager.{method} failed"))?;
    Ok(())
}

/// Triggers `PowerOff` or `Reboot` on the system bus.
pub fn execute(action: PowerAction) -> Result<()> {
    let conn = Connection::system().context("failed to connect to system D-Bus")?;
    call_login1(&conn, action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use zbus::interface;

    struct MockLogin1 {
        calls: Arc<Mutex<Vec<(String, bool)>>>,
    }

    #[interface(name = "org.freedesktop.login1.Manager")]
    impl MockLogin1 {
        fn power_off(&self, interactive: bool) {
            self.calls
                .lock()
                .unwrap()
                .push(("PowerOff".to_owned(), interactive));
        }
        fn reboot(&self, interactive: bool) {
            self.calls
                .lock()
                .unwrap()
                .push(("Reboot".to_owned(), interactive));
        }
    }

    #[test]
    fn calls_power_off_and_reboot_on_login1() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (s1, s2) = std::os::unix::net::UnixStream::pair().unwrap();
        let guid = zbus::Guid::generate();
        let server_calls = calls.clone();
        let server_thread = std::thread::spawn(move || {
            zbus::blocking::connection::Builder::async_io_unix_stream(s1)
                .p2p()
                .server(guid)
                .unwrap()
                .serve_at(
                    "/org/freedesktop/login1",
                    MockLogin1 {
                        calls: server_calls,
                    },
                )
                .unwrap()
                .build()
                .unwrap()
        });
        let client = zbus::blocking::connection::Builder::async_io_unix_stream(s2)
            .p2p()
            .build()
            .unwrap();
        let _server = server_thread.join().unwrap();

        call_login1(&client, PowerAction::Reboot).unwrap();
        call_login1(&client, PowerAction::PowerOff).unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            vec![("Reboot".to_owned(), false), ("PowerOff".to_owned(), false)]
        );
    }
}
