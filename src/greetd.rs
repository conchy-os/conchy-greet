//! `greetd` JSON IPC client (`$GREETD_SOCK`) with length-prefixed framing.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Upper bound on a single IPC message from `greetd`.
const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request<'a> {
    CreateSession {
        username: &'a str,
    },
    PostAuthMessageResponse {
        #[serde(skip_serializing_if = "Option::is_none")]
        response: Option<&'a str>,
    },
    StartSession {
        cmd: Vec<String>,
        env: Vec<String>,
    },
    CancelSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMessageType {
    Visible,
    Secret,
    Info,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorType {
    AuthError,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Success,
    Error {
        error_type: ErrorType,
        description: String,
    },
    AuthMessage {
        auth_message_type: AuthMessageType,
        auth_message: String,
    },
}

/// Synchronous framed connection to `greetd`.
pub struct GreetdClient {
    stream: UnixStream,
}

impl GreetdClient {
    pub fn connect_env() -> Result<Self> {
        let path = std::env::var_os("GREETD_SOCK")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow!("GREETD_SOCK is not set"))?;
        Self::connect(Path::new(&path))
    }

    pub fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .with_context(|| format!("failed to connect to greetd socket {}", path.display()))?;
        Ok(Self { stream })
    }

    pub fn send(&mut self, req: &Request<'_>) -> Result<Response> {
        let payload = serde_json::to_vec(req)?;
        let len = u32::try_from(payload.len())
            .context("greetd request exceeded 4 GiB")?
            .to_ne_bytes();
        self.stream.write_all(&len)?;
        self.stream.write_all(&payload)?;
        self.stream.flush()?;

        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .context("failed to read greetd response length")?;
        let resp_len = u32::from_ne_bytes(len_buf) as usize;
        if resp_len > MAX_FRAME_BYTES {
            bail!("greetd response too large ({resp_len} bytes)");
        }
        let mut buf = vec![0u8; resp_len];
        self.stream
            .read_exact(&mut buf)
            .context("failed to read greetd response body")?;
        let resp = serde_json::from_slice(&buf).context("invalid JSON from greetd")?;
        Ok(resp)
    }

    /// Best-effort cancel so stale PAM conversations never block a retry.
    pub fn cancel_quietly(&mut self) {
        let _ = self.send(&Request::CancelSession);
    }
}

/// Status or prompt message forwarded from PAM via `greetd` (`info` / `error`),
/// such as `pam_fprintd` touch/retry prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPrompt {
    pub message: String,
    pub is_error: bool,
    pub is_fingerprint: bool,
}

/// Events emitted by a `greetd` authentication worker to the UI loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthEvent {
    /// Live PAM status/prompt (e.g. "Place your right index finger on the fingerprint reader").
    Prompt(AuthPrompt),
    /// Final outcome of the login attempt.
    Finished(AuthOutcome),
}

/// Outcome of submitting a login attempt to `greetd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Session started cleanly; `greetd` now expects the greeter to exit 0.
    Started,
    /// PAM requested a password, but the attempt was initiated without one
    /// (e.g. a fingerprint-first login fell through to `pam_unix.so`).
    PasswordRequired(Option<String>),
    /// Invalid credentials (`error_type == auth_error`).
    Denied(String),
    /// Non-auth or socket failure.
    Error(String),
}

/// Returns `true` if a PAM `AuthMessage` appears to come from a fingerprint module
/// such as `pam_fprintd.so`.
pub fn is_fingerprint_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("finger")
        || lower.contains("fprint")
        || lower.contains("swipe")
        || lower.contains("biometric")
}

fn normalize_pam_message(msg: &str) -> String {
    msg.trim().trim_end_matches(':').trim().to_owned()
}

/// Authenticates `username` with `password` and starts `cmd` with `env`.
///
/// Opens a fresh connection per attempt (matching `greetd`'s recommendation
/// to close/cancel cleanly after failed PAM attempts).
#[cfg(test)]
pub fn authenticate_and_start(
    sock_path: Option<&Path>,
    username: &str,
    password: Zeroizing<String>,
    cmd: Vec<String>,
    env: Vec<String>,
) -> AuthOutcome {
    authenticate_and_start_with_progress(sock_path, username, Some(password), cmd, env, |_| {})
}

/// Authenticates `username` (optionally with `password`, or `None` for
/// fingerprint/passwordless login) while streaming PAM `info`/`error` prompts
/// to `on_prompt` as they arrive.
pub fn authenticate_and_start_with_progress<F>(
    sock_path: Option<&Path>,
    username: &str,
    password: Option<Zeroizing<String>>,
    cmd: Vec<String>,
    env: Vec<String>,
    mut on_prompt: F,
) -> AuthOutcome
where
    F: FnMut(AuthPrompt),
{
    let client = match sock_path {
        Some(p) => GreetdClient::connect(p),
        None => GreetdClient::connect_env(),
    };
    let mut client = match client {
        Ok(c) => c,
        Err(e) => return AuthOutcome::Error(format!("{e:#}")),
    };

    let mut resp = match client.send(&Request::CreateSession { username }) {
        Ok(r) => r,
        Err(e) => return AuthOutcome::Error(format!("create_session failed: {e:#}")),
    };

    let mut sent_password = false;
    let mut last_prompt: Option<String> = None;
    loop {
        match resp {
            Response::Success => {
                drop(password);
                return match client.send(&Request::StartSession { cmd, env }) {
                    Ok(Response::Success) => AuthOutcome::Started,
                    Ok(Response::Error {
                        error_type: ErrorType::AuthError,
                        description,
                    }) => {
                        client.cancel_quietly();
                        AuthOutcome::Denied(description)
                    }
                    Ok(Response::Error { description, .. }) => {
                        client.cancel_quietly();
                        AuthOutcome::Error(description)
                    }
                    Ok(Response::AuthMessage { auth_message, .. }) => {
                        client.cancel_quietly();
                        AuthOutcome::Error(format!(
                            "unexpected auth prompt during start: {auth_message}"
                        ))
                    }
                    Err(e) => {
                        client.cancel_quietly();
                        AuthOutcome::Error(format!("start_session failed: {e:#}"))
                    }
                };
            }
            Response::Error {
                error_type: ErrorType::AuthError,
                description,
            } => {
                drop(password);
                client.cancel_quietly();
                let msg = if description.is_empty() {
                    "Incorrect password".to_owned()
                } else {
                    description
                };
                return AuthOutcome::Denied(msg);
            }
            Response::Error { description, .. } => {
                drop(password);
                client.cancel_quietly();
                return AuthOutcome::Error(description);
            }
            Response::AuthMessage {
                auth_message_type,
                auth_message,
            } => {
                let answer = match auth_message_type {
                    AuthMessageType::Secret | AuthMessageType::Visible => {
                        let Some(pw) = password.as_ref() else {
                            client.cancel_quietly();
                            return AuthOutcome::PasswordRequired(last_prompt);
                        };
                        if sent_password {
                            drop(password);
                            client.cancel_quietly();
                            return AuthOutcome::Denied(if auth_message.is_empty() {
                                "Authentication failed".to_owned()
                            } else {
                                auth_message
                            });
                        }
                        sent_password = true;
                        Some(pw.as_str())
                    }
                    AuthMessageType::Info | AuthMessageType::Error => {
                        let text = normalize_pam_message(&auth_message);
                        if !text.is_empty() {
                            let is_error = auth_message_type == AuthMessageType::Error;
                            let is_fingerprint = is_fingerprint_message(&text);
                            last_prompt = Some(text.clone());
                            on_prompt(AuthPrompt {
                                message: text,
                                is_error,
                                is_fingerprint,
                            });
                        }
                        None
                    }
                };
                resp = match client.send(&Request::PostAuthMessageResponse { response: answer }) {
                    Ok(r) => r,
                    Err(e) => {
                        drop(password);
                        client.cancel_quietly();
                        return AuthOutcome::Error(format!("auth response failed: {e:#}"));
                    }
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn read_msg(stream: &mut UnixStream) -> serde_json::Value {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).unwrap();
        let len = u32::from_ne_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn write_json(stream: &mut UnixStream, v: serde_json::Value) {
        let bytes = serde_json::to_vec(&v).unwrap();
        let len = (bytes.len() as u32).to_ne_bytes();
        stream.write_all(&len).unwrap();
        stream.write_all(&bytes).unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn secret_challenge_and_start_session_succeed() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let r1 = read_msg(&mut s);
            assert_eq!(r1["type"], "create_session");
            assert_eq!(r1["username"], "alice");
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "secret",
                    "auth_message": "Password:"
                }),
            );

            let r2 = read_msg(&mut s);
            assert_eq!(r2["type"], "post_auth_message_response");
            assert_eq!(r2["response"], "s3cr3t");
            write_json(&mut s, serde_json::json!({ "type": "success" }));

            let r3 = read_msg(&mut s);
            assert_eq!(r3["type"], "start_session");
            assert_eq!(r3["cmd"], serde_json::json!(["conchy-session"]));
            assert_eq!(r3["env"], serde_json::json!(["XDG_SESSION_TYPE=wayland"]));
            write_json(&mut s, serde_json::json!({ "type": "success" }));
        });

        let res = authenticate_and_start(
            Some(&sock),
            "alice",
            Zeroizing::new("s3cr3t".to_owned()),
            vec!["conchy-session".to_owned()],
            vec!["XDG_SESSION_TYPE=wayland".to_owned()],
        );
        assert_eq!(res, AuthOutcome::Started);
        srv.join().unwrap();
    }

    #[test]
    fn wrong_password_cancels_session_and_returns_denied() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = read_msg(&mut s);
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "secret",
                    "auth_message": "Password:"
                }),
            );
            let _ = read_msg(&mut s);
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "error",
                    "error_type": "auth_error",
                    "description": "Authentication failure"
                }),
            );
            let cancel = read_msg(&mut s);
            assert_eq!(cancel["type"], "cancel_session");
            write_json(&mut s, serde_json::json!({ "type": "success" }));
        });

        let res = authenticate_and_start(
            Some(&sock),
            "alice",
            Zeroizing::new("wrong".to_owned()),
            vec!["conchy-session".to_owned()],
            vec![],
        );
        assert_eq!(
            res,
            AuthOutcome::Denied("Authentication failure".to_owned())
        );
        srv.join().unwrap();
    }

    #[test]
    fn passwordless_session_and_info_messages_work() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = read_msg(&mut s);
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "info",
                    "auth_message": "Last login: today"
                }),
            );
            let ack = read_msg(&mut s);
            assert_eq!(ack["type"], "post_auth_message_response");
            assert!(ack.get("response").is_none());
            write_json(&mut s, serde_json::json!({ "type": "success" }));

            let start = read_msg(&mut s);
            assert_eq!(start["type"], "start_session");
            write_json(&mut s, serde_json::json!({ "type": "success" }));
        });

        let res = authenticate_and_start(
            Some(&sock),
            "conchy",
            Zeroizing::new(String::new()),
            vec!["conchy-session".to_owned()],
            vec![],
        );
        assert_eq!(res, AuthOutcome::Started);
        srv.join().unwrap();
    }

    #[test]
    fn fingerprint_retry_prompts_stream_and_succeed_without_password() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let r1 = read_msg(&mut s);
            assert_eq!(r1["type"], "create_session");
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "info",
                    "auth_message": "Place your right index finger on the fingerprint reader"
                }),
            );
            let ack1 = read_msg(&mut s);
            assert_eq!(ack1["type"], "post_auth_message_response");
            assert!(ack1.get("response").is_none());

            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "error",
                    "auth_message": "Failed to match fingerprint"
                }),
            );
            let ack2 = read_msg(&mut s);
            assert_eq!(ack2["type"], "post_auth_message_response");
            assert!(ack2.get("response").is_none());

            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "info",
                    "auth_message": "Place your right index finger on the fingerprint reader again"
                }),
            );
            let ack3 = read_msg(&mut s);
            assert_eq!(ack3["type"], "post_auth_message_response");
            write_json(&mut s, serde_json::json!({ "type": "success" }));

            let start = read_msg(&mut s);
            assert_eq!(start["type"], "start_session");
            write_json(&mut s, serde_json::json!({ "type": "success" }));
        });

        let mut prompts = Vec::new();
        let res = authenticate_and_start_with_progress(
            Some(&sock),
            "alice",
            None,
            vec!["conchy-session".to_owned()],
            vec![],
            |p| prompts.push(p),
        );
        assert_eq!(res, AuthOutcome::Started);
        assert_eq!(prompts.len(), 3);
        assert!(prompts[0].is_fingerprint && !prompts[0].is_error);
        assert!(prompts[1].is_fingerprint && prompts[1].is_error);
        assert_eq!(prompts[1].message, "Failed to match fingerprint");
        assert!(prompts[2].is_fingerprint && !prompts[2].is_error);
        srv.join().unwrap();
    }

    #[test]
    fn fingerprint_fallback_to_password_succeeds_when_password_provided() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = read_msg(&mut s);
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "error",
                    "auth_message": "Failed to match fingerprint"
                }),
            );
            let _ = read_msg(&mut s);
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "secret",
                    "auth_message": "Password:"
                }),
            );
            let pw = read_msg(&mut s);
            assert_eq!(pw["response"], "fallback-pw");
            write_json(&mut s, serde_json::json!({ "type": "success" }));

            let start = read_msg(&mut s);
            assert_eq!(start["type"], "start_session");
            write_json(&mut s, serde_json::json!({ "type": "success" }));
        });

        let mut prompts = Vec::new();
        let res = authenticate_and_start_with_progress(
            Some(&sock),
            "alice",
            Some(Zeroizing::new("fallback-pw".to_owned())),
            vec!["conchy-session".to_owned()],
            vec![],
            |p| prompts.push(p),
        );
        assert_eq!(res, AuthOutcome::Started);
        assert_eq!(prompts.len(), 1);
        assert!(prompts[0].is_fingerprint && prompts[0].is_error);
        srv.join().unwrap();
    }

    #[test]
    fn passwordless_fingerprint_attempt_falling_through_to_secret_cancels_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = read_msg(&mut s);
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "error",
                    "auth_message": "Failed to match fingerprint"
                }),
            );
            let _ = read_msg(&mut s);
            write_json(
                &mut s,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "secret",
                    "auth_message": "Password:"
                }),
            );
            let cancel = read_msg(&mut s);
            assert_eq!(cancel["type"], "cancel_session");
            write_json(&mut s, serde_json::json!({ "type": "success" }));
        });

        let res = authenticate_and_start_with_progress(
            Some(&sock),
            "alice",
            None,
            vec!["conchy-session".to_owned()],
            vec![],
            |_| {},
        );
        assert_eq!(
            res,
            AuthOutcome::PasswordRequired(Some("Failed to match fingerprint".to_owned()))
        );
        srv.join().unwrap();
    }

    #[test]
    fn detects_fingerprint_pam_messages() {
        assert!(is_fingerprint_message(
            "Place your right index finger on the fingerprint reader"
        ));
        assert!(is_fingerprint_message(
            "Swipe your finger across the sensor"
        ));
        assert!(is_fingerprint_message("pam_fprintd: verification failed"));
        assert!(!is_fingerprint_message("Password:"));
        assert!(!is_fingerprint_message("Last login: today"));
    }
}
