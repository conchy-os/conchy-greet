# Conchy Greet

The login screen for Conchy OS. Pick an account and a session, check the keyboard layout and sign in through greetd.

[Conchy OS](https://github.com/conchy-os/conchy-os) · [Lock screen](https://github.com/conchy-os/conchy-lock) · [Session](https://github.com/conchy-os/conchy-session)

![Offline preview of account, session and keyboard controls on the login screen](docs/media/greet.jpg)

## Preview without logging out

```sh
conchy-greet --png welcome.png --size 1280x720 --scale 1 --user conchy
conchy-greet --png caps.png --state caps --layout US
```

The PNG renderer works offline. For an interactive preview in a regular window, run `env -u GREETD_SOCK conchy-greet --demo` and use the demo password `demo`.

## How login works

The greeter runs on a Wayland layer surface. It sends authentication responses to greetd and uses the selected session after login. [Conchy Lock](https://github.com/conchy-os/conchy-lock) shares the rendering code and handles unlocking an existing session.

## Build

Check out `conchy-lock` alongside this repository so Cargo can resolve `../conchy-lock/crates/ui`. Run `cargo build --release --locked`, then use `target/release/conchy-greet --png preview.png`.

See [packaging](packaging) and the [desktop service definition](https://github.com/conchy-os/conchy-system/blob/main/resources/20-conchy-de.kdl) for the login environment.
