//! Wayland layer-shell greeter frontend (`zwlr_layer_shell_v1` + `--demo` window).

use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use conchy_lock_ui::{
    background, clock_strings, render_frame_xrgb, Background, LockConfig, Palette, PasswordInput,
    Phase, RgbaImage, Scene, SceneOptions, StatusHint,
};
use smithay_client_toolkit::{
    compositor::{CompositorHandler, CompositorState},
    delegate_compositor, delegate_keyboard, delegate_layer, delegate_output, delegate_pointer,
    delegate_registry, delegate_seat, delegate_shm, delegate_xdg_shell, delegate_xdg_window,
    output::{OutputHandler, OutputState},
    reexports::{
        calloop::{
            channel::{self, Event as ChannelEvent},
            timer::{TimeoutAction, Timer},
            EventLoop, LoopHandle,
        },
        calloop_wayland_source::WaylandSource,
        client::{
            globals::registry_queue_init,
            protocol::{wl_keyboard, wl_output, wl_pointer, wl_seat, wl_shm, wl_surface},
            Connection, QueueHandle,
        },
    },
    registry::{ProvidesRegistryState, RegistryState},
    registry_handlers,
    seat::{
        keyboard::{KeyEvent, KeyboardHandler, Keysym, Modifiers, RawModifiers},
        pointer::{PointerEvent, PointerEventKind, PointerHandler},
        Capability, SeatHandler, SeatState,
    },
    shell::{
        wlr_layer::{
            Anchor, KeyboardInteractivity, Layer, LayerShell, LayerShellHandler, LayerSurface,
            LayerSurfaceConfigure,
        },
        xdg::{
            window::{Window, WindowConfigure, WindowDecorations, WindowHandler},
            XdgShell,
        },
        WaylandSurface,
    },
    shm::{slot::SlotPool, Shm, ShmHandler},
};
use tiny_skia::{Pixmap, PixmapPaint, Transform};

use crate::chrome::{composite_bar_xrgb, ChromeAction, ChromeRenderer, ChromeState, LogicalRect};
use crate::greetd::{self, AuthEvent, AuthOutcome};
use crate::keymap::LayoutTracker;
use crate::power::{self, PowerAction};
use crate::state::{default_state_path, load_state, save_state, GreeterState};
use crate::system::{build_session_env, list_sessions, list_users, SessionEntry, UserEntry};

pub struct Options {
    pub demo: bool,
    pub wallpaper: Option<std::path::PathBuf>,
}

enum Kind {
    Layer(#[allow(dead_code)] LayerSurface),
    Window(#[allow(dead_code)] Window),
}

struct Surf {
    wl: wl_surface::WlSurface,
    _kind: Kind,
    output: Option<wl_output::WlOutput>,
    size: (u32, u32),
    scale: i32,
    pool: Option<SlotPool>,
    bg: Option<Rc<Background>>,
    chrome_strip: Option<Pixmap>,
    hits: Vec<(ChromeAction, LogicalRect)>,
    frame_pending: bool,
    dirty: bool,
}

enum PowerOutcome {
    Ok,
    Err(String),
}

struct TaggedAuthEvent {
    gen: u64,
    event: AuthEvent,
}

#[derive(Default)]
struct AuthSessionState {
    gen: u64,
    active: Option<greetd::CancelHandle>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyOutcome {
    Ignored,
    Redraw,
    Submit,
    CancelAuth,
    CycleUser,
    CycleSession,
    SwitchLayout,
    Power(PowerAction),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthUiEffect {
    Ignored,
    Redraw,
    Started,
}

fn classify_key(
    input: &mut PasswordInput,
    keysym: Keysym,
    utf8: Option<&str>,
    now: Instant,
) -> KeyOutcome {
    if input.ui().phase == Phase::Checking {
        return if keysym == Keysym::Escape {
            KeyOutcome::CancelAuth
        } else {
            KeyOutcome::Ignored
        };
    }
    if input.is_locked_for_input() {
        return KeyOutcome::Ignored;
    }
    match keysym {
        Keysym::Return | Keysym::KP_Enter => KeyOutcome::Submit,
        Keysym::Tab | Keysym::F1 => KeyOutcome::CycleUser,
        Keysym::F2 => KeyOutcome::CycleSession,
        Keysym::F3 => KeyOutcome::SwitchLayout,
        Keysym::F10 => KeyOutcome::Power(PowerAction::PowerOff),
        Keysym::F11 => KeyOutcome::Power(PowerAction::Reboot),
        Keysym::BackSpace => {
            if input.backspace() {
                KeyOutcome::Redraw
            } else {
                KeyOutcome::Ignored
            }
        }
        Keysym::Escape => {
            if input.clear() {
                KeyOutcome::Redraw
            } else {
                KeyOutcome::Ignored
            }
        }
        _ => {
            if let Some(text) = utf8 {
                if input.push_text(text, now) {
                    return KeyOutcome::Redraw;
                }
            }
            KeyOutcome::Ignored
        }
    }
}

fn cancel_in_flight_auth(
    input: &mut PasswordInput,
    auth: &mut AuthSessionState,
    now: Instant,
) -> bool {
    if input.ui().phase != Phase::Checking {
        return false;
    }
    if let Some(handle) = auth.active.as_ref() {
        if !handle.cancel_async() {
            return false;
        }
    }
    auth.gen = auth.gen.wrapping_add(1);
    auth.active = None;
    input.cancel_checking(now);
    input.ui_mut().message = None;
    input.set_hint(Some(StatusHint::info(
        "Authentication cancelled — enter password",
    )));
    true
}

fn apply_auth_event(
    tagged: TaggedAuthEvent,
    input: &mut PasswordInput,
    auth: &mut AuthSessionState,
    now: Instant,
) -> AuthUiEffect {
    // Once greetd has accepted StartSession, always complete login handoff even
    // if a concurrent cancellation tried to bump the generation counter.
    if matches!(tagged.event, AuthEvent::Finished(AuthOutcome::Started)) {
        auth.active = None;
        input.set_hint(None);
        input.finish_success(now);
        return AuthUiEffect::Started;
    }
    if tagged.gen != auth.gen {
        return AuthUiEffect::Ignored;
    }
    if matches!(tagged.event, AuthEvent::Finished(_)) {
        auth.active = None;
    }
    match tagged.event {
        AuthEvent::Prompt(prompt) => {
            let hint = if prompt.is_error {
                StatusHint::warn(prompt.message)
            } else {
                StatusHint::info(prompt.message)
            };
            if input.set_hint(Some(hint)) {
                AuthUiEffect::Redraw
            } else {
                AuthUiEffect::Ignored
            }
        }
        AuthEvent::Finished(AuthOutcome::Started) => {
            input.set_hint(None);
            input.finish_success(now);
            AuthUiEffect::Started
        }
        AuthEvent::Finished(AuthOutcome::PasswordRequired(reason)) => {
            input.cancel_checking(now);
            let hint = match reason {
                Some(msg) if greetd::is_fingerprint_message(&msg) => {
                    StatusHint::warn(format!("{msg} — enter password"))
                }
                Some(msg) => StatusHint::info(msg),
                None => StatusHint::info("Enter password"),
            };
            input.set_hint(Some(hint));
            AuthUiEffect::Redraw
        }
        AuthEvent::Finished(AuthOutcome::Cancelled) => {
            input.cancel_checking(now);
            input.ui_mut().message = None;
            input.set_hint(Some(StatusHint::info(
                "Authentication cancelled — enter password",
            )));
            AuthUiEffect::Redraw
        }
        AuthEvent::Finished(AuthOutcome::Denied(msg)) => {
            input.set_hint(None);
            input.finish_failure(Some(msg), now);
            AuthUiEffect::Redraw
        }
        AuthEvent::Finished(AuthOutcome::Error(msg)) => {
            tracing::error!("greetd error: {msg}");
            input.set_hint(None);
            input.finish_failure(Some(msg), now);
            AuthUiEffect::Redraw
        }
    }
}

struct GreetApp {
    qh: QueueHandle<GreetApp>,
    loop_handle: LoopHandle<'static, GreetApp>,
    demo: bool,

    registry: RegistryState,
    outputs: OutputState,
    seats: SeatState,
    shm: Shm,
    compositor: CompositorState,
    layer_shell: Option<LayerShell>,
    xdg: Option<XdgShell>,
    keyboard: Option<wl_keyboard::WlKeyboard>,
    pointer: Option<wl_pointer::WlPointer>,
    pointer_pos: Option<(wl_surface::WlSurface, f32, f32)>,
    hovered: Option<ChromeAction>,

    surfs: Vec<Surf>,

    cfg: LockConfig,
    pal: Palette,
    wallpaper: Option<RgbaImage>,
    scene: Scene,
    chrome: ChromeRenderer,

    input: PasswordInput,
    users: Vec<UserEntry>,
    user_idx: usize,
    sessions: Vec<SessionEntry>,
    session_idx: usize,
    layouts: LayoutTracker,
    state_path: std::path::PathBuf,

    auth_tx: channel::Sender<TaggedAuthEvent>,
    auth_state: AuthSessionState,
    fp_retries_remaining: usize,
    fp_retry_timer: Option<smithay_client_toolkit::reexports::calloop::RegistrationToken>,
    power_tx: channel::Sender<PowerOutcome>,

    exit: bool,
    exit_error: Option<String>,
}

pub fn run(opts: Options) -> Result<()> {
    let conn = Connection::connect_to_env()?;
    let (globals, event_queue) = registry_queue_init(&conn)?;
    let qh = event_queue.handle();
    let mut event_loop: EventLoop<GreetApp> = EventLoop::try_new()?;
    let loop_handle = event_loop.handle();
    WaylandSource::new(conn.clone(), event_queue)
        .insert(loop_handle.clone())
        .map_err(|e| anyhow!("wayland source: {e}"))?;

    let users = list_users();
    let sessions = list_sessions();
    let state_path = default_state_path();
    let saved = load_state(&state_path);

    let user_idx = saved
        .last_user
        .as_deref()
        .and_then(|u| users.iter().position(|e| e.username == u))
        .unwrap_or(0);
    let session_idx = saved
        .last_session
        .as_deref()
        .and_then(|id| sessions.iter().position(|s| s.id == id))
        .unwrap_or(0);

    let initial_username = users
        .get(user_idx)
        .map(|u| u.username.as_str())
        .unwrap_or("");
    let mut cfg = LockConfig::load_for_greeter_user(initial_username);
    if let Some(w) = opts.wallpaper {
        cfg.wallpaper = Some(w);
    }
    let pal = Palette::load_for_greeter_user(initial_username);
    let wallpaper = background::load_wallpaper(&cfg);

    let mut layouts = LayoutTracker::default();
    layouts.refresh_from_wm();

    let (auth_tx, auth_rx) = channel::channel::<TaggedAuthEvent>();
    loop_handle
        .insert_source(auth_rx, |ev, _, app| {
            if let ChannelEvent::Msg(res) = ev {
                app.on_auth(res);
            }
        })
        .map_err(|e| anyhow!("auth channel: {e}"))?;

    let (power_tx, power_rx) = channel::channel::<PowerOutcome>();
    loop_handle
        .insert_source(power_rx, |ev, _, app| {
            if let ChannelEvent::Msg(res) = ev {
                app.on_power(res);
            }
        })
        .map_err(|e| anyhow!("power channel: {e}"))?;

    loop_handle
        .insert_source(Timer::from_duration(Duration::from_secs(1)), |_, _, app| {
            app.tick();
            TimeoutAction::ToDuration(Duration::from_secs(1))
        })
        .map_err(|e| anyhow!("timer: {e}"))?;

    let now = Instant::now();
    let (time, date) = clock_strings();
    let initial_user = &users[user_idx];
    let initial_session = &sessions[session_idx];

    let mut input = PasswordInput::new(time, date, now);
    input.ui_mut().session = Some(initial_session.name.clone());
    input.ui_mut().keyboard_layout = Some(layouts.short_label());

    let scene = Scene::with_options(
        pal.clone(),
        SceneOptions::greeter(initial_user.label(), initial_user.avatar.clone()),
    );

    let mut app = GreetApp {
        qh: qh.clone(),
        loop_handle: loop_handle.clone(),
        demo: opts.demo,
        registry: RegistryState::new(&globals),
        outputs: OutputState::new(&globals, &qh),
        seats: SeatState::new(&globals, &qh),
        shm: Shm::bind(&globals, &qh)?,
        compositor: CompositorState::bind(&globals, &qh)?,
        layer_shell: None,
        xdg: None,
        keyboard: None,
        pointer: None,
        pointer_pos: None,
        hovered: None,
        surfs: Vec::new(),
        cfg,
        pal,
        wallpaper,
        scene,
        chrome: ChromeRenderer::new(),
        input,
        users,
        user_idx,
        sessions,
        session_idx,
        layouts,
        state_path,
        auth_tx,
        auth_state: AuthSessionState::default(),
        fp_retries_remaining: 4,
        fp_retry_timer: None,
        power_tx,
        exit: false,
        exit_error: None,
    };

    event_loop.dispatch(Duration::from_millis(50), &mut app)?;
    event_loop.dispatch(Duration::from_millis(50), &mut app)?;

    if opts.demo {
        app.xdg = Some(XdgShell::bind(&globals, &qh).map_err(|e| anyhow!("xdg_shell: {e}"))?);
        app.create_demo_window();
    } else {
        let layer_shell = LayerShell::bind(&globals, &qh)
            .map_err(|e| anyhow!("compositor lacks wlr-layer-shell: {e}"))?;
        app.layer_shell = Some(layer_shell);
        let outs: Vec<_> = app.outputs.outputs().collect();
        for o in outs {
            app.create_layer_surface(o);
        }
    }

    // Ask PAM once on arrival. An empty attempt never supplies a password.
    if !opts.demo
        && std::env::var_os("GREETD_SOCK").is_some()
        && std::fs::read_to_string("/etc/pam.d/greetd").is_ok_and(|stack| {
            stack.lines().any(|line| {
                matches!(
                    line.split_whitespace()
                        .take(3)
                        .collect::<Vec<_>>()
                        .as_slice(),
                    ["auth" | "-auth", "sufficient", "pam_fprintd.so"]
                )
            })
        })
    {
        app.submit();
    }

    while !app.exit {
        event_loop.dispatch(None, &mut app)?;
        app.draw_dirty();
    }
    conn.flush().ok();

    if let Some(err) = app.exit_error {
        return Err(anyhow!(err));
    }
    Ok(())
}

impl GreetApp {
    fn current_user(&self) -> &UserEntry {
        &self.users[self.user_idx]
    }

    fn current_session(&self) -> &SessionEntry {
        &self.sessions[self.session_idx]
    }

    fn chrome_state(&self) -> ChromeState {
        ChromeState {
            user_label: self.current_user().label().to_owned(),
            user_count: self.users.len(),
            session_label: self.current_session().name.clone(),
            session_count: self.sessions.len(),
            layout_label: self.layouts.short_label(),
            hovered: self.hovered,
        }
    }

    fn create_layer_surface(&mut self, output: wl_output::WlOutput) {
        let Some(layer_shell) = &self.layer_shell else {
            return;
        };
        let scale = self
            .outputs
            .info(&output)
            .map_or(1, |i| i.scale_factor.max(1));
        let wl = self.compositor.create_surface(&self.qh);
        wl.set_buffer_scale(scale);
        let ls = layer_shell.create_layer_surface(
            &self.qh,
            wl.clone(),
            Layer::Top,
            Some("conchy-greet"),
            Some(&output),
        );
        ls.set_anchor(Anchor::TOP | Anchor::BOTTOM | Anchor::LEFT | Anchor::RIGHT);
        ls.set_exclusive_zone(-1);
        ls.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
        ls.commit();
        self.surfs.push(Surf {
            wl,
            _kind: Kind::Layer(ls),
            output: Some(output),
            size: (0, 0),
            scale,
            pool: None,
            bg: None,
            chrome_strip: None,
            hits: Vec::new(),
            frame_pending: false,
            dirty: false,
        });
    }

    fn create_demo_window(&mut self) {
        let xdg = self.xdg.as_ref().unwrap();
        let wl = self.compositor.create_surface(&self.qh);
        let win = xdg.create_window(wl.clone(), WindowDecorations::RequestServer, &self.qh);
        win.set_title("conchy-greet preview");
        win.set_app_id("conchy-greet");
        win.commit();
        self.surfs.push(Surf {
            wl,
            _kind: Kind::Window(win),
            output: None,
            size: (0, 0),
            scale: 1,
            pool: None,
            bg: None,
            chrome_strip: None,
            hits: Vec::new(),
            frame_pending: false,
            dirty: false,
        });
    }

    fn idx(&self, wl: &wl_surface::WlSurface) -> Option<usize> {
        self.surfs.iter().position(|s| &s.wl == wl)
    }

    fn request_draw(&mut self, i: usize) {
        if let Some(s) = self.surfs.get_mut(i) {
            if s.size.0 > 0 && s.size.1 > 0 {
                s.dirty = true;
            }
        }
    }

    fn redraw_all(&mut self) {
        for i in 0..self.surfs.len() {
            self.request_draw(i);
        }
        self.draw_dirty();
    }

    fn draw_dirty(&mut self) {
        let now = Instant::now();
        for i in 0..self.surfs.len() {
            let s = &self.surfs[i];
            if s.dirty && !s.frame_pending && s.size.0 > 0 && s.size.1 > 0 {
                self.paint(i, now);
            }
        }
    }

    fn paint(&mut self, i: usize, now: Instant) {
        let (lw, lh) = self.surfs[i].size;
        let scale = self.surfs[i].scale.max(1) as u32;
        let (pw, ph) = (lw * scale, lh * scale);

        if self.surfs[i].bg.is_none() {
            let bg = background::build(
                self.wallpaper.as_ref(),
                pw,
                ph,
                scale as f32,
                &self.cfg,
                &self.pal,
            );
            self.surfs[i].bg = Some(Rc::new(bg));
        }
        let bg = self.surfs[i].bg.clone().unwrap();

        let chrome_state = self.chrome_state();
        let strip_h_logical = 68.min(lh);
        let strip_h_phys = strip_h_logical * scale;
        let mut strip = self.surfs[i]
            .chrome_strip
            .take()
            .unwrap_or_else(|| Pixmap::new(pw, strip_h_phys.max(1)).unwrap());
        if strip.width() != pw || strip.height() != strip_h_phys.max(1) {
            strip = Pixmap::new(pw, strip_h_phys.max(1)).unwrap();
        } else {
            strip.data_mut().fill(0);
        }

        // Render bottom pills inside strip-local coordinates, mapping Y back to screen space.
        let mut hits = self.chrome.render(
            lw,
            strip_h_logical,
            scale,
            &self.pal,
            &chrome_state,
            Some(&mut strip),
        );
        let y_offset = (lh - strip_h_logical) as f32;
        for (_, r) in &mut hits {
            r.y += y_offset;
        }

        let s = &mut self.surfs[i];
        s.hits = hits;

        let pool = s.pool.get_or_insert_with(|| {
            SlotPool::new((pw * ph * 4) as usize * 2, &self.shm).expect("shm pool")
        });
        let stride = pw as i32 * 4;
        let Ok((buffer, canvas)) =
            pool.create_buffer(pw as i32, ph as i32, stride, wl_shm::Format::Xrgb8888)
        else {
            tracing::warn!("shm buffer allocation failed");
            s.chrome_strip = Some(strip);
            return;
        };

        let animating =
            match render_frame_xrgb(&bg, &mut self.scene, self.input.ui(), scale, now, canvas) {
                Ok(anim) => anim,
                Err(e) => {
                    tracing::warn!("frame render failed: {e}");
                    s.chrome_strip = Some(strip);
                    return;
                }
            };

        composite_bar_xrgb(&strip, pw, ph, canvas);
        s.chrome_strip = Some(strip);

        s.wl.set_buffer_scale(s.scale);
        s.wl.damage_buffer(0, 0, pw as i32, ph as i32);
        if animating {
            s.wl.frame(&self.qh, s.wl.clone());
            s.frame_pending = true;
        }
        s.dirty = false;
        if buffer.attach_to(&s.wl).is_err() {
            tracing::warn!("attach failed");
        }
        s.wl.commit();
    }

    fn tick(&mut self) {
        let (time, date) = clock_strings();
        let mut changed = self.input.set_clock(time, date);
        if self.layouts.refresh_from_wm() {
            self.input.ui_mut().keyboard_layout = Some(self.layouts.short_label());
            changed = true;
        }
        if changed {
            self.redraw_all();
        }
    }

    fn cancel_fp_retry(&mut self) {
        if let Some(tok) = self.fp_retry_timer.take() {
            self.loop_handle.remove(tok);
        }
    }

    fn schedule_fp_retry(&mut self) {
        self.cancel_fp_retry();
        let timer = Timer::from_duration(Duration::from_millis(1500));
        match self.loop_handle.insert_source(timer, |_, _, app| {
            app.fp_retry_timer = None;
            if !app.exit
                && app.input.ui().phase != Phase::Checking
                && !app.input.is_locked_for_input()
                && app.input.ui().len == 0
            {
                app.submit();
            }
            TimeoutAction::Drop
        }) {
            Ok(tok) => self.fp_retry_timer = Some(tok),
            Err(e) => tracing::warn!("failed to schedule fingerprint retry timer: {e}"),
        }
    }

    fn cycle_user(&mut self) {
        if self.users.len() <= 1 || self.input.is_locked_for_input() {
            return;
        }
        self.cancel_fp_retry();
        self.fp_retries_remaining = 4;
        self.user_idx = (self.user_idx + 1) % self.users.len();
        self.input.clear();
        self.input.ui_mut().message = None;
        self.input.set_hint(None);
        let u = self.users[self.user_idx].clone();
        self.cfg = LockConfig::load_for_greeter_user(&u.username);
        self.pal = Palette::load_for_greeter_user(&u.username);
        self.wallpaper = background::load_wallpaper(&self.cfg);
        let label = u.label().to_owned();
        self.scene = Scene::with_options(self.pal.clone(), SceneOptions::greeter(label, u.avatar));
        for s in &mut self.surfs {
            s.bg = None;
        }
        self.redraw_all();
    }

    fn cycle_session(&mut self) {
        if self.sessions.len() <= 1 || self.input.is_locked_for_input() {
            return;
        }
        self.session_idx = (self.session_idx + 1) % self.sessions.len();
        self.input.ui_mut().session = Some(self.sessions[self.session_idx].name.clone());
        self.redraw_all();
    }

    fn switch_layout(&mut self) {
        self.layouts.switch_next();
        self.input.ui_mut().keyboard_layout = Some(self.layouts.short_label());
        self.redraw_all();
    }

    fn trigger_power(&mut self, action: PowerAction) {
        let tx = self.power_tx.clone();
        std::thread::spawn(move || {
            let res = match power::execute(action) {
                Ok(()) => PowerOutcome::Ok,
                Err(e) => PowerOutcome::Err(format!("{}: {e:#}", action.label())),
            };
            let _ = tx.send(res);
        });
    }

    fn on_power(&mut self, res: PowerOutcome) {
        if let PowerOutcome::Err(msg) = res {
            tracing::warn!("{msg}");
            self.input.ui_mut().message = Some(msg);
            self.redraw_all();
        }
    }

    fn perform_action(&mut self, action: ChromeAction) {
        match action {
            ChromeAction::CycleUser => self.cycle_user(),
            ChromeAction::CycleSession => self.cycle_session(),
            ChromeAction::SwitchLayout => self.switch_layout(),
            ChromeAction::Reboot => self.trigger_power(PowerAction::Reboot),
            ChromeAction::PowerOff => self.trigger_power(PowerAction::PowerOff),
        }
    }

    fn handle_key(&mut self, ev: KeyEvent) {
        let now = Instant::now();
        match classify_key(&mut self.input, ev.keysym, ev.utf8.as_deref(), now) {
            KeyOutcome::Ignored => {}
            KeyOutcome::Redraw => {
                self.cancel_fp_retry();
                self.redraw_all();
            }
            KeyOutcome::Submit => {
                self.cancel_fp_retry();
                self.submit();
            }
            KeyOutcome::CancelAuth => {
                self.cancel_fp_retry();
                if cancel_in_flight_auth(&mut self.input, &mut self.auth_state, now) {
                    self.redraw_all();
                }
            }
            KeyOutcome::CycleUser => self.cycle_user(),
            KeyOutcome::CycleSession => self.cycle_session(),
            KeyOutcome::SwitchLayout => self.switch_layout(),
            KeyOutcome::Power(action) => self.trigger_power(action),
        }
    }

    fn submit(&mut self) {
        let now = Instant::now();
        let demo = self.demo && std::env::var_os("GREETD_SOCK").is_none();
        let pw = if let Some(pw) = self.input.begin_submit(now) {
            Some(pw)
        } else if !demo
            && !conchy_lock_ui::input::password_only()
            && self.input.begin_empty_submit(now)
        {
            // Allow Enter on an empty password pill to trigger fingerprint / passwordless PAM.
            self.input
                .set_hint(Some(StatusHint::info("Checking fingerprint…")));
            None
        } else {
            return;
        };

        self.auth_state.gen = self.auth_state.gen.wrapping_add(1);
        let gen = self.auth_state.gen;
        let cancel = if demo {
            greetd::CancelHandle::demo()
        } else {
            greetd::CancelHandle::for_env()
        };
        self.auth_state.active = Some(cancel.clone());

        let username = self.current_user().username.clone();
        let session = self.current_session().clone();
        let cmd = session.cmd.clone();
        let env = build_session_env(&session);
        let tx = self.auth_tx.clone();

        std::thread::spawn(move || {
            let outcome = if demo {
                std::thread::sleep(Duration::from_millis(250));
                if cancel.is_cancelled() {
                    AuthOutcome::Cancelled
                } else if pw.as_deref().map(String::as_str) == Some("demo") {
                    AuthOutcome::Started
                } else {
                    AuthOutcome::Denied("Incorrect password (demo accepts \"demo\")".to_owned())
                }
            } else {
                let prompt_tx = tx.clone();
                greetd::authenticate_and_start_cancellable(
                    None,
                    &username,
                    pw,
                    cmd,
                    env,
                    &cancel,
                    move |prompt| {
                        let _ = prompt_tx.send(TaggedAuthEvent {
                            gen,
                            event: AuthEvent::Prompt(prompt),
                        });
                    },
                )
            };
            let _ = tx.send(TaggedAuthEvent {
                gen,
                event: AuthEvent::Finished(outcome),
            });
        });
        self.redraw_all();
    }

    fn on_auth(&mut self, ev: TaggedAuthEvent) {
        let now = Instant::now();
        let should_retry_fp = matches!(
            &ev.event,
            AuthEvent::Finished(AuthOutcome::PasswordRequired(Some(msg)))
                if greetd::is_fingerprint_message(msg)
        ) && ev.gen == self.auth_state.gen
            && self.fp_retries_remaining > 0
            && self.input.ui().len == 0;

        match apply_auth_event(ev, &mut self.input, &mut self.auth_state, now) {
            AuthUiEffect::Ignored => {}
            AuthUiEffect::Redraw => {
                if should_retry_fp {
                    self.fp_retries_remaining -= 1;
                    self.input.set_hint(Some(StatusHint::warn(
                        "Fingerprint did not match — lift finger & try again (or type password)",
                    )));
                    self.schedule_fp_retry();
                }
                self.redraw_all();
            }
            AuthUiEffect::Started => {
                self.cancel_fp_retry();
                save_state(
                    &self.state_path,
                    &GreeterState {
                        last_user: Some(self.current_user().username.clone()),
                        last_session: Some(self.current_session().id.clone()),
                    },
                );
                self.redraw_all();
                self.exit = true;
            }
        }
    }
}

/// Renders an offline greeter preview image using `conchy-lock-ui` + bottom chrome strip.
pub fn render_greeter_png(
    out: &std::path::Path,
    mut opts: conchy_lock_ui::PreviewOptions,
    layout_label: &str,
    user_count: usize,
    session_count: usize,
) -> Result<()> {
    if opts.session.is_none() {
        opts.session = Some("Conchy OS".to_owned());
    }
    if opts.keyboard_layout.is_none() {
        opts.keyboard_layout = Some(layout_label.to_owned());
    }
    let pal = Palette::load();
    let mut pixmap = conchy_lock_ui::render_preview_pixmap(&opts)?;
    let strip_h_logical = 68.min(opts.height);
    let strip_h_phys = (strip_h_logical * opts.scale.max(1)).max(1);
    let mut strip = Pixmap::new(pixmap.width(), strip_h_phys).unwrap();
    let mut chrome = ChromeRenderer::new();
    let chrome_state = ChromeState {
        user_label: opts.user.clone().unwrap_or_else(|| "alice".to_owned()),
        user_count,
        session_label: opts
            .session
            .clone()
            .unwrap_or_else(|| "Conchy OS".to_owned()),
        session_count,
        layout_label: layout_label.to_owned(),
        hovered: None,
    };
    chrome.render(
        opts.width,
        strip_h_logical,
        opts.scale,
        &pal,
        &chrome_state,
        Some(&mut strip),
    );
    let y_phys = (pixmap.height() - strip_h_phys) as i32;
    pixmap.draw_pixmap(
        0,
        y_phys,
        strip.as_ref(),
        &PixmapPaint::default(),
        Transform::identity(),
        None,
    );
    pixmap.save_png(out)?;
    Ok(())
}

impl CompositorHandler for GreetApp {
    fn scale_factor_changed(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        wl: &wl_surface::WlSurface,
        scale: i32,
    ) {
        if let Some(i) = self.idx(wl) {
            self.surfs[i].scale = scale.max(1);
            self.surfs[i].bg = None;
            self.request_draw(i);
        }
    }
    fn transform_changed(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_surface::WlSurface,
        _: wayland_client::protocol::wl_output::Transform,
    ) {
    }
    fn frame(&mut self, _: &Connection, _: &QueueHandle<Self>, wl: &wl_surface::WlSurface, _: u32) {
        if let Some(i) = self.idx(wl) {
            self.surfs[i].frame_pending = false;
            self.surfs[i].dirty = true;
        }
    }
    fn surface_enter(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_surface::WlSurface,
        _: &wl_output::WlOutput,
    ) {
    }
    fn surface_leave(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_surface::WlSurface,
        _: &wl_output::WlOutput,
    ) {
    }
}

impl OutputHandler for GreetApp {
    fn output_state(&mut self) -> &mut OutputState {
        &mut self.outputs
    }
    fn new_output(&mut self, _: &Connection, _: &QueueHandle<Self>, output: wl_output::WlOutput) {
        if !self.demo && self.layer_shell.is_some() {
            self.create_layer_surface(output);
        }
    }
    fn update_output(&mut self, _: &Connection, _: &QueueHandle<Self>, _: wl_output::WlOutput) {}
    fn output_destroyed(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        output: wl_output::WlOutput,
    ) {
        self.surfs.retain(|s| s.output.as_ref() != Some(&output));
    }
}

impl LayerShellHandler for GreetApp {
    fn closed(&mut self, _: &Connection, _: &QueueHandle<Self>, layer: &LayerSurface) {
        let wl = layer.wl_surface().clone();
        self.surfs.retain(|s| s.wl != wl);
        if self.surfs.is_empty() {
            self.exit = true;
        }
    }

    fn configure(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        layer: &LayerSurface,
        configure: LayerSurfaceConfigure,
        _: u32,
    ) {
        let w = if configure.new_size.0 > 0 {
            configure.new_size.0
        } else {
            1280
        };
        let h = if configure.new_size.1 > 0 {
            configure.new_size.1
        } else {
            800
        };
        if let Some(i) = self.idx(layer.wl_surface()) {
            self.surfs[i].size = (w, h);
            self.surfs[i].bg = None;
            self.request_draw(i);
        }
    }
}

impl WindowHandler for GreetApp {
    fn request_close(&mut self, _: &Connection, _: &QueueHandle<Self>, _: &Window) {
        self.exit = true;
    }
    fn configure(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        window: &Window,
        configure: WindowConfigure,
        _: u32,
    ) {
        let w = configure.new_size.0.map_or(1280, |v| v.get());
        let h = configure.new_size.1.map_or(800, |v| v.get());
        if let Some(i) = self.idx(window.wl_surface()) {
            self.surfs[i].size = (w, h);
            self.surfs[i].bg = None;
            self.request_draw(i);
        }
    }
}

impl SeatHandler for GreetApp {
    fn seat_state(&mut self) -> &mut SeatState {
        &mut self.seats
    }
    fn new_seat(&mut self, _: &Connection, _: &QueueHandle<Self>, _: wl_seat::WlSeat) {}
    fn new_capability(
        &mut self,
        _: &Connection,
        qh: &QueueHandle<Self>,
        seat: wl_seat::WlSeat,
        cap: Capability,
    ) {
        if cap == Capability::Keyboard && self.keyboard.is_none() {
            match self.seats.get_keyboard_with_repeat(
                qh,
                &seat,
                None,
                self.loop_handle.clone(),
                Box::new(|app: &mut GreetApp, _kbd, ev| app.handle_key(ev)),
            ) {
                Ok(kb) => self.keyboard = Some(kb),
                Err(e) => tracing::error!("keyboard: {e}"),
            }
        }
        if cap == Capability::Pointer && self.pointer.is_none() {
            match self.seats.get_pointer(qh, &seat) {
                Ok(ptr) => self.pointer = Some(ptr),
                Err(e) => tracing::error!("pointer: {e}"),
            }
        }
    }
    fn remove_capability(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: wl_seat::WlSeat,
        cap: Capability,
    ) {
        if cap == Capability::Keyboard {
            if let Some(kb) = self.keyboard.take() {
                kb.release();
            }
        }
        if cap == Capability::Pointer {
            if let Some(ptr) = self.pointer.take() {
                ptr.release();
            }
        }
    }
    fn remove_seat(&mut self, _: &Connection, _: &QueueHandle<Self>, _: wl_seat::WlSeat) {}
}

impl KeyboardHandler for GreetApp {
    fn enter(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        _: &wl_surface::WlSurface,
        _: u32,
        _: &[u32],
        _: &[Keysym],
    ) {
    }
    fn leave(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        _: &wl_surface::WlSurface,
        _: u32,
    ) {
    }
    fn press_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        _: u32,
        ev: KeyEvent,
    ) {
        self.handle_key(ev);
    }
    fn repeat_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        _: u32,
        ev: KeyEvent,
    ) {
        self.handle_key(ev);
    }
    fn release_key(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        _: u32,
        _: KeyEvent,
    ) {
    }
    fn update_modifiers(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_keyboard::WlKeyboard,
        _: u32,
        m: Modifiers,
        _: RawModifiers,
        layout: u32,
    ) {
        let mut dirty = self.input.set_caps(m.caps_lock);
        if self.layouts.set_group(layout) {
            self.input.ui_mut().keyboard_layout = Some(self.layouts.short_label());
            dirty = true;
        }
        if dirty {
            self.redraw_all();
        }
    }
}

impl PointerHandler for GreetApp {
    fn pointer_frame(
        &mut self,
        _: &Connection,
        _: &QueueHandle<Self>,
        _: &wl_pointer::WlPointer,
        events: &[PointerEvent],
    ) {
        let mut clicked: Option<ChromeAction> = None;
        for ev in events {
            let (px, py) = (ev.position.0 as f32, ev.position.1 as f32);
            match ev.kind {
                PointerEventKind::Enter { .. } | PointerEventKind::Motion { .. } => {
                    self.pointer_pos = Some((ev.surface.clone(), px, py));
                    let next_hover = self.idx(&ev.surface).and_then(|i| {
                        self.surfs[i]
                            .hits
                            .iter()
                            .find(|(_, r)| r.contains(px, py))
                            .map(|(a, _)| *a)
                    });
                    if next_hover != self.hovered {
                        self.hovered = next_hover;
                        self.redraw_all();
                    }
                }
                PointerEventKind::Leave { .. } => {
                    self.pointer_pos = None;
                    if self.hovered.is_some() {
                        self.hovered = None;
                        self.redraw_all();
                    }
                }
                PointerEventKind::Press { button: 0x110, .. } => {
                    if let Some(i) = self.idx(&ev.surface) {
                        if let Some((a, _)) =
                            self.surfs[i].hits.iter().find(|(_, r)| r.contains(px, py))
                        {
                            clicked = Some(*a);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(action) = clicked {
            self.perform_action(action);
        }
    }
}

impl ShmHandler for GreetApp {
    fn shm_state(&mut self) -> &mut Shm {
        &mut self.shm
    }
}

impl ProvidesRegistryState for GreetApp {
    fn registry(&mut self) -> &mut RegistryState {
        &mut self.registry
    }
    registry_handlers![OutputState, SeatState];
}

delegate_compositor!(GreetApp);
delegate_output!(GreetApp);
delegate_shm!(GreetApp);
delegate_seat!(GreetApp);
delegate_keyboard!(GreetApp);
delegate_pointer!(GreetApp);
delegate_layer!(GreetApp);
delegate_xdg_shell!(GreetApp);
delegate_xdg_window!(GreetApp);
delegate_registry!(GreetApp);

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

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
    fn escape_during_active_pam_wait_cancels_greetd_and_unlocks_password_input() {
        let now = Instant::now();
        let mut input = PasswordInput::new("12:00".into(), "Monday, 1 June".into(), now);
        assert!(input.push_text("s3cr3t", now));
        let pw = input.begin_submit(now).expect("submitted password");
        assert!(input.is_locked_for_input());
        assert_eq!(input.ui().phase, Phase::Checking);

        // Non-Escape keys remain blocked while authentication is in flight.
        assert_eq!(
            classify_key(&mut input, Keysym::a, Some("a"), now),
            KeyOutcome::Ignored
        );
        assert_eq!(
            classify_key(&mut input, Keysym::Return, None, now),
            KeyOutcome::Ignored
        );

        // Set up a mock greetd socket that blocks after emitting a fingerprint prompt.
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let (prompt_tx, prompt_rx) = std::sync::mpsc::channel();
        let (cancelled_tx, cancelled_rx) = std::sync::mpsc::channel();
        let srv = std::thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let _ = read_msg(&mut s1);
            write_json(
                &mut s1,
                serde_json::json!({
                    "type": "auth_message",
                    "auth_message_type": "info",
                    "auth_message": "Place your right index finger on the fingerprint reader"
                }),
            );
            // Cancellation can close the first socket before the prompt acknowledgement.

            let (mut s2, _) = listener.accept().unwrap();
            let cancel_req = read_msg(&mut s2);
            assert_eq!(cancel_req["type"], "cancel_session");
            write_json(&mut s2, serde_json::json!({ "type": "success" }));
            let _ = cancelled_tx.send(());
        });

        let cancel = greetd::CancelHandle::for_socket(sock.clone());
        let mut auth = AuthSessionState {
            gen: 1,
            active: Some(cancel.clone()),
        };

        let sock_worker = sock.clone();
        let cancel_worker = cancel.clone();
        let worker = std::thread::spawn(move || {
            greetd::authenticate_and_start_cancellable(
                Some(&sock_worker),
                "alice",
                Some(pw),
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
            .expect("expected PAM fingerprint prompt");
        assert_eq!(
            apply_auth_event(
                TaggedAuthEvent {
                    gen: 1,
                    event: AuthEvent::Prompt(prompt),
                },
                &mut input,
                &mut auth,
                now,
            ),
            AuthUiEffect::Redraw
        );
        assert!(input.is_locked_for_input());

        // Pressing Escape while PAM is waiting returns CancelAuth.
        assert_eq!(
            classify_key(&mut input, Keysym::Escape, None, now),
            KeyOutcome::CancelAuth
        );
        assert!(cancel_in_flight_auth(&mut input, &mut auth, now));

        // Password input is immediately unlocked with a clear status message and 0 failed attempts.
        assert!(!input.is_locked_for_input());
        assert_eq!(input.ui().phase, Phase::Idle);
        assert_eq!(input.ui().attempts, 0);
        assert_eq!(
            input.ui().hint,
            Some(StatusHint::info(
                "Authentication cancelled — enter password"
            ))
        );

        // User can immediately type a password again.
        assert_eq!(
            classify_key(&mut input, Keysym::x, Some("x"), now),
            KeyOutcome::Redraw
        );
        assert_eq!(input.ui().len, 1);

        // Mock greetd received cancel_session and the worker finished with Cancelled.
        cancelled_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("cancel_session must be delivered to greetd");
        let worker_outcome = worker.join().unwrap();
        assert_eq!(worker_outcome, AuthOutcome::Cancelled);

        // Late event from the cancelled generation must not clobber the new UI state.
        assert_eq!(
            apply_auth_event(
                TaggedAuthEvent {
                    gen: 1,
                    event: AuthEvent::Finished(AuthOutcome::Denied("stale".to_owned())),
                },
                &mut input,
                &mut auth,
                now,
            ),
            AuthUiEffect::Ignored
        );
        assert_eq!(input.ui().phase, Phase::Idle);
        assert_eq!(input.ui().len, 1);
        assert_eq!(input.ui().attempts, 0);

        srv.join().unwrap();
    }

    #[test]
    fn escape_is_ignored_after_auth_already_succeeded() {
        let now = Instant::now();
        let mut input = PasswordInput::new("12:00".into(), "Monday, 1 June".into(), now);
        input.finish_success(now);
        assert!(input.is_locked_for_input());
        assert_eq!(
            classify_key(&mut input, Keysym::Escape, None, now),
            KeyOutcome::Ignored
        );
    }

    #[test]
    fn escape_after_start_session_does_not_abort_or_drop_started_event() {
        let now = Instant::now();
        let mut input = PasswordInput::new("12:00".into(), "Monday, 1 June".into(), now);
        assert!(input.push_text("s3cr3t", now));
        let _pw = input.begin_submit(now).expect("submitted password");
        assert_eq!(input.ui().phase, Phase::Checking);

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("greetd.sock");
        let cancel = greetd::CancelHandle::for_socket(sock);
        assert!(cancel.mark_starting_session());

        let mut auth = AuthSessionState {
            gen: 7,
            active: Some(cancel.clone()),
        };

        // Pressing Escape once StartSession has begun must not cancel UI state or bump gen.
        assert!(!cancel_in_flight_auth(&mut input, &mut auth, now));
        assert_eq!(auth.gen, 7);
        assert!(auth.active.is_some());
        assert_eq!(input.ui().phase, Phase::Checking);

        // When StartSession finishes, the greeter still completes login handoff.
        assert_eq!(
            apply_auth_event(
                TaggedAuthEvent {
                    gen: 7,
                    event: AuthEvent::Finished(AuthOutcome::Started),
                },
                &mut input,
                &mut auth,
                now,
            ),
            AuthUiEffect::Started
        );
        assert!(auth.active.is_none());
        assert_eq!(input.ui().phase, Phase::Success);

        // Defense-in-depth: even with a mismatched generation, AuthOutcome::Started still wins.
        let mut input2 = PasswordInput::new("12:00".into(), "Monday, 1 June".into(), now);
        let mut auth2 = AuthSessionState {
            gen: 9,
            active: None,
        };
        assert_eq!(
            apply_auth_event(
                TaggedAuthEvent {
                    gen: 8,
                    event: AuthEvent::Finished(AuthOutcome::Started),
                },
                &mut input2,
                &mut auth2,
                now,
            ),
            AuthUiEffect::Started
        );
        assert_eq!(input2.ui().phase, Phase::Success);
    }
}
