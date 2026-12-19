//! `greetd` JSON IPC client (`$GREETD_SOCK`) with length-prefixed framing.

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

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
    /// Cancelled by the user while PAM/greetd was still in flight.
    Cancelled,
}

/// Handle allowing the UI thread to cancel an in-flight `greetd` authentication attempt.
#[derive(Clone, Default)]
pub struct CancelHandle {
    cancelled: Arc<AtomicBool>,
    starting_session: Arc<AtomicBool>,
    stream: Arc<Mutex<Option<UnixStream>>>,
    sock_path: Arc<Mutex<Option<PathBuf>>>,
    use_env_sock: bool,
}

impl CancelHandle {
    /// Creates a cancel handle targeting `$GREETD_SOCK`.
    pub fn for_env() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            starting_session: Arc::new(AtomicBool::new(false)),
            stream: Arc::new(Mutex::new(None)),
            sock_path: Arc::new(Mutex::new(None)),
            use_env_sock: true,
        }
    }

    /// Creates a cancel handle targeting an explicit `greetd` socket path.
    #[cfg(test)]
    pub fn for_socket(path: PathBuf) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            starting_session: Arc::new(AtomicBool::new(false)),
            stream: Arc::new(Mutex::new(None)),
            sock_path: Arc::new(Mutex::new(Some(path))),
            use_env_sock: false,
        }
    }

    /// Creates a cancel handle for demo mode without IPC socket cancellation.
    pub fn demo() -> Self {
        Self::default()
    }

    /// Returns `true` once cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Atomically transitions into the non-cancellable `StartSession` phase.
    /// Returns `false` if cancellation was already requested before this point.
    pub fn mark_starting_session(&self) -> bool {
        let _guard = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        if self.cancelled.load(Ordering::SeqCst) {
            return false;
        }
        self.starting_session.store(true, Ordering::SeqCst);
        true
    }

    fn attach_stream(&self, stream: Option<UnixStream>) {
        if let Ok(mut guard) = self.stream.lock() {
            if let Some(s) = stream {
                if self.is_cancelled() {
                    let _ = s.shutdown(Shutdown::Both);
                    *guard = None;
                } else {
                    *guard = Some(s);
                }
            } else {
                *guard = None;
            }
        }
    }

    fn resolve_sock_path(&self) -> Option<PathBuf> {
        if let Ok(guard) = self.sock_path.lock() {
            if let Some(p) = guard.as_ref() {
                return Some(p.clone());
            }
        }
        if self.use_env_sock {
            return std::env::var_os("GREETD_SOCK")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
        }
        None
    }

    /// Marks the attempt cancelled and shuts down the active worker socket so any
    /// blocking read returns immediately.
    ///
    /// Returns `false` without shutting down the stream if `StartSession` has already
    /// begun.
    pub fn mark_cancelled_and_shutdown(&self) -> bool {
        let guard = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        if self.starting_session.load(Ordering::SeqCst) {
            return false;
        }
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(stream) = guard.as_ref() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        true
    }

    /// Cancels an in-flight attempt without blocking the UI thread: shuts down the
    /// worker's socket, queues a framed `cancel_session` request on the `greetd`
    /// socket so it precedes any subsequent `create_session`, and drains the reply
    /// on a short-lived background thread.
    ///
    /// Once `StartSession` has begun (`mark_starting_session()` succeeded), this is
    /// a no-op and returns `false` so an accepted login is never aborted mid-handoff.
    pub fn cancel_async(&self) -> bool {
        if !self.mark_cancelled_and_shutdown() {
            return false;
        }
        if let Some(path) = self.resolve_sock_path() {
            match send_cancel_request(&path) {
                Ok(mut stream) => {
                    std::thread::spawn(move || {
                        drain_response_with_timeout(&mut stream, Duration::from_millis(500));
                    });
                }
                Err(e) => {
                    tracing::debug!("greetd cancel_session skipped: {e:#}");
                }
            }
        }
        true
    }
}

fn send_cancel_request(path: &Path) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(path)
        .with_context(|| format!("failed to connect to greetd socket {}", path.display()))?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let payload = serde_json::to_vec(&Request::CancelSession)?;
    let len = u32::try_from(payload.len())
        .context("greetd request exceeded 4 GiB")?
        .to_ne_bytes();
    stream.write_all(&len)?;
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(stream)
}

fn drain_response_with_timeout(stream: &mut UnixStream, timeout: Duration) {
    let _ = stream.set_read_timeout(Some(timeout));
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_ok() {
        let resp_len = u32::from_ne_bytes(len_buf) as usize;
        if resp_len <= MAX_FRAME_BYTES {
            let mut buf = vec![0u8; resp_len];
            let _ = stream.read_exact(&mut buf);
        }
    }
}

/// Sends a best-effort synchronous `cancel_session` request to `greetd` over a fresh
/// connection with short I/O timeouts so cancellation never hangs.
#[allow(dead_code)]
pub fn cancel_session(sock_path: Option<&Path>) -> Result<()> {
    let path = match sock_path {
        Some(p) => p.to_path_buf(),
        None => std::env::var_os("GREETD_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("GREETD_SOCK is not set"))?,
    };
    let mut stream = send_cancel_request(&path)?;
    drain_response_with_timeout(&mut stream, Duration::from_millis(500));
    Ok(())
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
#[cfg(test)]
pub fn authenticate_and_start_with_progress<F>(
    sock_path: Option<&Path>,
    username: &str,
    password: Option<Zeroizing<String>>,
    cmd: Vec<String>,
    env: Vec<String>,
    on_prompt: F,
) -> AuthOutcome
where
    F: FnMut(AuthPrompt),
{
    authenticate_and_start_cancellable(
        sock_path,
        username,
        password,
        cmd,
        env,
        &CancelHandle::default(),
        on_prompt,
    )
}

/// Authenticates `username` (optionally with `password`, or `None` for
/// fingerprint/passwordless login) while streaming PAM `info`/`error` prompts
/// to `on_prompt` and honoring cancellation via `cancel`.
pub fn authenticate_and_start_cancellable<F>(
    sock_path: Option<&Path>,
    username: &str,
    password: Option<Zeroizing<String>>,
    cmd: Vec<String>,
    env: Vec<String>,
    cancel: &CancelHandle,
    mut on_prompt: F,
) -> AuthOutcome
where
    F: FnMut(AuthPrompt),
{
    if cancel.is_cancelled() {
        return AuthOutcome::Cancelled;
    }

    let client = match sock_path {
        Some(p) => GreetdClient::connect(p),
        None => GreetdClient::connect_env(),
    };
    let mut client = match client {
        Ok(c) => c,
        Err(e) => {
            if cancel.is_cancelled() {
                return AuthOutcome::Cancelled;
            }
            return AuthOutcome::Error(format!("{e:#}"));
        }
    };
    cancel.attach_stream(client.stream.try_clone().ok());
    if cancel.is_cancelled() {
        cancel.attach_stream(None);
        return AuthOutcome::Cancelled;
    }

    let outcome = authenticate_loop(
        &mut client,
        username,
        password,
        cmd,
        env,
        cancel,
        &mut on_prompt,
    );
    cancel.attach_stream(None);
    outcome
}

fn authenticate_loop<F>(
    client: &mut GreetdClient,
    username: &str,
    password: Option<Zeroizing<String>>,
    cmd: Vec<String>,
    env: Vec<String>,
    cancel: &CancelHandle,
    on_prompt: &mut F,
) -> AuthOutcome
where
    F: FnMut(AuthPrompt),
{
    let mut resp = match client.send(&Request::CreateSession { username }) {
        Ok(r) => r,
        Err(e) => {
            if cancel.is_cancelled() {
                return AuthOutcome::Cancelled;
            }
            return AuthOutcome::Error(format!("create_session failed: {e:#}"));
        }
    };

    let mut sent_password = false;
    let mut last_prompt: Option<String> = None;
    loop {
        if cancel.is_cancelled() {
            drop(password);
            client.cancel_quietly();
            return AuthOutcome::Cancelled;
        }
        match resp {
            Response::Success => {
                drop(password);
                if !cancel.mark_starting_session() {
                    client.cancel_quietly();
                    return AuthOutcome::Cancelled;
                }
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
                        if cancel.is_cancelled() {
                            return AuthOutcome::Cancelled;
                        }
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
                if cancel.is_cancelled() {
                    drop(password);
                    client.cancel_quietly();
                    return AuthOutcome::Cancelled;
                }
                resp = match client.send(&Request::PostAuthMessageResponse { response: answer }) {
                    Ok(r) => r,
                    Err(e) => {
                        drop(password);
                        if cancel.is_cancelled() {
                            return AuthOutcome::Cancelled;
                        }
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

    #[test]
    fn cancel_handle_unblocks_fingerprint_wait_and_sends_cancel_session() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let (prompt_tx, prompt_rx) = std::sync::mpsc::channel();
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        let (cancelled_tx, cancelled_rx) = std::sync::mpsc::channel();

        let srv = thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let r1 = read_msg(&mut s1);
            assert_eq!(r1["type"], "create_session");
            write_json(
                &mut s1,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "info",
                    "auth_message": "Place your right index finger on the fingerprint reader"
                }),
            );
            let ack = read_msg(&mut s1);
            assert_eq!(ack["type"], "post_auth_message_response");
            // Signal that the client has acknowledged the info prompt and is now blocked
            // waiting on pam_fprintd.
            let _ = waiting_tx.send(());

            // Simulate pam_fprintd waiting for a finger touch while a second connection
            // delivers cancel_session.
            let (mut s2, _) = listener.accept().unwrap();
            let cancel_req = read_msg(&mut s2);
            assert_eq!(cancel_req["type"], "cancel_session");
            write_json(&mut s2, serde_json::json!({ "type": "success" }));
            let _ = cancelled_tx.send(());
        });

        let cancel = CancelHandle::for_socket(sock.clone());
        let cancel_worker = cancel.clone();
        let sock_worker = sock.clone();
        let worker = thread::spawn(move || {
            authenticate_and_start_cancellable(
                Some(&sock_worker),
                "alice",
                Some(Zeroizing::new("secret".to_owned())),
                vec!["conchy-session".to_owned()],
                vec![],
                &cancel_worker,
                move |p| {
                    let _ = prompt_tx.send(p);
                },
            )
        });

        let prompt = prompt_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("expected fingerprint prompt");
        assert!(prompt.is_fingerprint);
        waiting_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker should acknowledge info prompt before blocking");

        // Cancel while PAM is waiting for finger touch.
        cancel.cancel_async();

        cancelled_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("mock greetd should receive cancel_session");
        let outcome = worker.join().unwrap();
        assert_eq!(outcome, AuthOutcome::Cancelled);
        srv.join().unwrap();
    }

    #[test]
    fn cancel_async_is_noop_once_mark_starting_session_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let mut client = UnixStream::connect(&sock).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        listener.set_nonblocking(true).unwrap();

        let cancel = CancelHandle::for_socket(sock.clone());
        cancel.attach_stream(Some(client.try_clone().unwrap()));

        assert!(cancel.mark_starting_session());
        assert!(!cancel.cancel_async());

        // Must remain uncancelled.
        assert!(!cancel.is_cancelled());

        // Attached stream must remain open and usable.
        client.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");

        // Must NOT have connected to send cancel_session.
        let accept_err = listener
            .accept()
            .expect_err("cancel_async must not connect to greetd once StartSession has begun");
        assert_eq!(accept_err.kind(), std::io::ErrorKind::WouldBlock);

        // Conversely, once cancelled before StartSession, mark_starting_session must return false.
        let cancelled_first = CancelHandle::for_socket(sock);
        assert!(cancelled_first.mark_cancelled_and_shutdown());
        assert!(!cancelled_first.mark_starting_session());
    }
}
