# conchy-greet

Wayland display-manager greeter (`greetd`) for Conchy OS built on the shared `conchy-lock-ui` tiny-skia renderer.

## Principles & Roadmap
Read `../conchy-os/ROADMAP.md` before structural changes. Work directly on `main` branch.

## Conventions
- Comments and docstrings: English.
- Reuses visual primitives, theme/lock config, wallpaper blur, and password state from `../conchy-lock/crates/ui` (`conchy-lock-ui`); avoid duplicating layout or rendering logic from `conchy-lock`.
- Sensitive password buffers must use `zeroize::Zeroizing`.
- Always check with `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
