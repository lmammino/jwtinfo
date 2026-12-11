# jwtinfo website

The project page published to GitHub Pages by
[`.github/workflows/website.yml`](../.github/workflows/website.yml).
It is plain HTML, CSS and JavaScript with no bundler.

The "Try it" terminal boots Linux in the browser with
[unkernel](https://github.com/pithings/unkernel) and attaches a shell to an
[xterm.js](https://xtermjs.org/) terminal. unkernel runs unmodified aarch64
Linux programs, so the demo needs a static `aarch64-unknown-linux-musl`
build of jwtinfo. Its home directory holds a sample JWS, a JWE and the JWE's
key, taken from the test fixtures in `src/jwe/tests/fixtures`.

The terminal needs WebAssembly JSPI: Chrome and Edge 137+, Firefox 153+ or
Safari 27+.

## Local development

Build the demo binary. On an ARM64 Linux host:

```bash
sudo apt-get install -y musl-tools
rustup target add aarch64-unknown-linux-musl
cargo build --release --locked --target aarch64-unknown-linux-musl
```

Anywhere with Docker (natively fast on Apple silicon):

```bash
docker run --rm --platform linux/arm64 -v "$PWD":/src -w /src \
    -e CARGO_TARGET_DIR=/src/target/linux-arm64 rust:1-slim bash -c \
    'apt-get update && apt-get install -y musl-tools &&
     rustup target add aarch64-unknown-linux-musl &&
     cargo build --release --locked --target aarch64-unknown-linux-musl'
export JWTINFO_BIN="$PWD/target/linux-arm64/aarch64-unknown-linux-musl/release/jwtinfo"
```

Then build and serve the site from this directory:

```bash
npm ci
npm run dev    # http://localhost:8080 (PORT changes it)
```

`npm run build` writes the site to `dist/` without serving it.
