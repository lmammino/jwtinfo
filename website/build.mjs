// Builds the static site into dist/.
//
//   node build.mjs           build
//   node build.mjs --serve   build, then serve dist/ on http://localhost:8080
//
// JWTINFO_BIN points to a static aarch64 Linux build of jwtinfo for the
// demo terminal (default: ../target/aarch64-unknown-linux-musl/release/jwtinfo).
// GITHUB_TOKEN, if set, authenticates the lookup of the latest release tag.

import {
    cpSync,
    existsSync,
    mkdirSync,
    readFileSync,
    rmSync,
    statSync,
    writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const ROOT = dirname(fileURLToPath(import.meta.url));
const SRC = join(ROOT, "src");
const DIST = join(ROOT, "dist");
const MODULES = join(ROOT, "node_modules");
const FIXTURES = join(ROOT, "..", "src", "jwe", "tests", "fixtures");
const DEFAULT_BIN = join(
    ROOT,
    "..",
    "target",
    "aarch64-unknown-linux-musl",
    "release",
    "jwtinfo",
);
const PORT = Number(process.env.PORT ?? 8080);
const LATEST_RELEASE_API =
    "https://api.github.com/repos/lmammino/jwtinfo/releases/latest";
const VERSION_PLACEHOLDER = '<span id="latest-version">latest</span>';

// Only the files the browser entry loads. The GL and Vulkan renderers are
// fetched only when a page asks for them, and this one never does.
const UNKERNEL_FILES = [
    "dist/web.mjs",
    "dist/unkernel.wasm",
    "dist/_chunks/core.mjs",
    "dist/_chunks/client.mjs",
    "dist/_chunks/vk-host.mjs",
    "dist/_chunks/vk-shader.mjs",
    "LICENSE",
    "LICENSE-MIT",
    "THIRD-PARTY.md",
];

const XTERM_FILES = {
    "@xterm/xterm/lib/xterm.mjs": "xterm.mjs",
    "@xterm/xterm/css/xterm.css": "xterm.css",
    "@xterm/addon-fit/lib/addon-fit.mjs": "addon-fit.mjs",
};

// Test fixtures double as demo files: a JWE wrapping a JWS, and its RSA key.
const DEMO_FIXTURES = {
    "jwe_nested_token.txt": "jwe.txt",
    "priv_key_nested_jwt.pem": "key.pem",
};

const MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".woff2": "font/woff2",
    ".wasm": "application/wasm",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
};

function copy(from, to) {
    mkdirSync(dirname(to), { recursive: true });
    cpSync(from, to, { recursive: true });
}

function vendor() {
    for (const file of UNKERNEL_FILES) {
        const to = file.replace(/^dist\//, "");
        copy(
            join(MODULES, "unkernel", file),
            join(DIST, "vendor", "unkernel", to),
        );
    }

    for (const [from, to] of Object.entries(XTERM_FILES)) {
        copy(join(MODULES, from), join(DIST, "vendor", "xterm", to));
    }
}

function findBinary() {
    const bin = resolve(process.env.JWTINFO_BIN ?? DEFAULT_BIN);
    if (!existsSync(bin)) {
        throw new Error(
            `jwtinfo binary not found at ${bin}.\n` +
                "Build a static aarch64 Linux binary (see website/README.md) " +
                "or set JWTINFO_BIN.",
        );
    }

    return bin;
}

function demo(bin) {
    // Gzipped here because static hosts rarely compress binary files.
    const out = join(DIST, "demo");
    mkdirSync(out, { recursive: true });
    writeFileSync(
        join(out, "jwtinfo.gz"),
        gzipSync(readFileSync(bin), { level: 9 }),
    );

    for (const [from, to] of Object.entries(DEMO_FIXTURES)) {
        copy(join(FIXTURES, from), join(out, to));
    }
}

// Names the latest release on the Binaries tab. The download links always
// resolve to it, so a failed lookup only keeps the generic "latest" label.
async function latestVersion() {
    const headers = { accept: "application/vnd.github+json" };
    if (process.env.GITHUB_TOKEN) {
        headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
    }

    try {
        const res = await fetch(LATEST_RELEASE_API, { headers });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}`);
        }

        const { tag_name: tag } = await res.json();
        return tag;
    } catch (error) {
        console.warn(`Latest release lookup failed (${error.message}).`);
        return null;
    }
}

function escapeHtml(text) {
    const entities = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" };
    return text.replace(/[&<>"]/g, (char) => entities[char]);
}

function stampVersion(tag) {
    if (!tag) {
        return;
    }

    const page = join(DIST, "index.html");
    const html = readFileSync(page, "utf8");
    if (!html.includes(VERSION_PLACEHOLDER)) {
        throw new Error("Version placeholder missing from index.html.");
    }

    writeFileSync(
        page,
        html.replace(
            VERSION_PLACEHOLDER,
            `<span id="latest-version">${escapeHtml(tag)}</span>`,
        ),
    );
}

async function build() {
    if (!existsSync(MODULES)) {
        throw new Error("Run `npm ci` in website/ first.");
    }

    // Checked first, so a failed build leaves the previous dist/ in place.
    const bin = findBinary();

    rmSync(DIST, { recursive: true, force: true });
    copy(SRC, DIST);
    vendor();
    demo(bin);
    stampVersion(await latestVersion());
    console.log(`Built ${DIST}`);
}

function serve() {
    const server = createServer((req, res) => {
        const path = decodeURIComponent(
            new URL(req.url, "http://localhost").pathname,
        );
        let file = join(DIST, path);

        if (!file.startsWith(DIST) || !existsSync(file)) {
            res.writeHead(404).end("Not found");
            return;
        }

        if (statSync(file).isDirectory()) {
            file = join(file, "index.html");
        }

        const type = MIME_TYPES[extname(file)] ?? "application/octet-stream";
        res.writeHead(200, { "content-type": type });
        res.end(readFileSync(file));
    });

    server.listen(PORT, () => console.log(`Serving http://localhost:${PORT}/`));
}

await build();

if (process.argv.includes("--serve")) {
    serve();
}
