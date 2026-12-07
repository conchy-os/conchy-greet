//! `conchy-greet`: Layer-shell Wayland display manager greeter for `greetd`.

mod app;
mod chrome;
mod greetd;
mod keymap;
mod power;
mod state;
mod system;

use anyhow::Result;
use clap::Parser;
use conchy_lock_ui::{parse_size, PreviewAvatar, PreviewOptions, PreviewState};

#[derive(Parser)]
#[command(version, about = "Conchy OS display manager greeter for greetd")]
struct Cli {
    /// Preview in a regular window (password "demo" when $GREETD_SOCK is unset).
    #[arg(long)]
    demo: bool,

    /// Wallpaper override (defaults to /usr/share/conchy/defaults/lock.kdl & ~/.config/conchy/lock.kdl).
    #[arg(long, value_name = "PATH")]
    wallpaper: Option<std::path::PathBuf>,

    /// Render a preview to a PNG file and exit (no Wayland required).
    #[arg(long, value_name = "FILE")]
    png: Option<std::path::PathBuf>,

    /// With --png: idle | typing | checking | failed | caps | success
    #[arg(long, default_value = "idle")]
    state: String,

    /// With --png: logical size, e.g. 1440x900
    #[arg(long, default_value = "1440x900")]
    size: String,

    /// With --png: integer scale
    #[arg(long, default_value_t = 2)]
    scale: u32,

    /// With --png: displayed user name
    #[arg(long, default_value = "conchy")]
    user: String,

    /// With --png: displayed session name
    #[arg(long, default_value = "Conchy OS")]
    session: String,

    /// With --png: displayed keyboard layout badge
    #[arg(long, default_value = "US")]
    layout: String,
}

fn run_png(cli: &Cli, out: &std::path::Path) -> Result<()> {
    let (width, height) = parse_size(&cli.size)?;
    let state: PreviewState = cli.state.parse()?;
    app::render_greeter_png(
        out,
        PreviewOptions {
            width,
            height,
            scale: cli.scale,
            wallpaper: cli.wallpaper.clone(),
            config_dir: None,
            state,
            user: Some(cli.user.clone()),
            greeting_prefix: None,
            placeholder: None,
            session: Some(cli.session.clone()),
            keyboard_layout: Some(cli.layout.clone()),
            avatar: PreviewAvatar::None,
        },
        &cli.layout,
        2,
        2,
    )
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    if let Some(out) = &cli.png {
        if let Err(e) = run_png(&cli, out) {
            eprintln!("conchy-greet: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(e) = app::run(app::Options {
        demo: cli.demo,
        wallpaper: cli.wallpaper,
    }) {
        eprintln!("conchy-greet: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_png_flags_and_renders_file() {
        let cli = Cli::try_parse_from([
            "conchy-greet",
            "--png",
            "/tmp/out.png",
            "--state",
            "caps",
            "--size",
            "1280x720",
            "--scale",
            "1",
            "--user",
            "alice",
            "--session",
            "Conchy OS",
            "--layout",
            "RU",
        ])
        .unwrap();
        assert_eq!(cli.user, "alice");
        assert_eq!(cli.layout, "RU");

        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("greet.png");
        let opts = PreviewOptions {
            width: 800,
            height: 600,
            scale: 1,
            wallpaper: None,
            config_dir: Some(dir.path().to_path_buf()),
            state: PreviewState::Caps,
            user: Some("alice".to_owned()),
            greeting_prefix: None,
            placeholder: None,
            session: Some("Conchy OS".to_owned()),
            keyboard_layout: Some("RU".to_owned()),
            avatar: PreviewAvatar::None,
        };
        app::render_greeter_png(&out, opts, "RU", 2, 2).unwrap();
        assert!(out.is_file());
        assert!(std::fs::metadata(&out).unwrap().len() > 1024);
    }
}
