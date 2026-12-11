// The live demo: boots Linux (unkernel) in the page and attaches a shell
// to an xterm.js terminal.
//
//   xterm.js  <-- keys / output -->  pty  <-- vsock -->  Linux kernel (wasm)
//                                                          /usr/local/bin/jwtinfo  (host mount)
//                                                          /root/{token.txt,jwe.txt,key.pem}

import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { checkSupport, createKernel, gunzipIfNeeded, MemoryFs } from "unkernel";

// The guest only runs jwtinfo, so a small machine is enough.
const MEMORY_MIB = 256;
const HOME = "/root";
const BIN_DIR = "/usr/local/bin";
const EXECUTABLE = 0o755;

const FONT_FAMILY = '"Red Hat Mono", ui-monospace, Menlo, Consolas, monospace';
const FONT_SIZE = 14;

const CLEAR_LINE = "\x15"; // Ctrl-U: drops whatever the user was typing
const ENTER = "\r";
const DIM = "\x1b[2m";
const RESET = "\x1b[0m";
const NEWLINE = "\r\n";

// The login shell's /etc/profile resets PATH, so ~/.profile adds jwtinfo's directory back.
const PROFILE = `export PATH=${BIN_DIR}:$PATH
export TOKEN="$(cat ~/token.txt)"
PS1='\\[\\033[1;33m\\]jwtinfo\\[\\033[0m\\] \\w \\$ '
`;

const WELCOME = [
    `${DIM}Linux on WebAssembly, running in this tab with no network.${RESET}`,
    "",
    "Files: token.txt (also in $TOKEN), jwe.txt and key.pem",
    "Try:   jwtinfo $TOKEN",
    "",
].join(NEWLINE);

const THEME = {
    background: "#141b28",
    foreground: "#dce3ee",
    cursor: "#e0a43a",
    cursorAccent: "#141b28",
    selectionBackground: "#3a4a66",
    black: "#1e2737",
    red: "#e57a7a",
    green: "#8cc59a",
    yellow: "#e0a43a",
    blue: "#8fa9e8",
    magenta: "#d68ab9",
    cyan: "#7cc4cf",
    white: "#dce3ee",
    brightBlack: "#5b6678",
    brightRed: "#f09a9a",
    brightGreen: "#a8d8b4",
    brightYellow: "#f0c070",
    brightBlue: "#afc3f0",
    brightMagenta: "#e6a9cf",
    brightCyan: "#9ed6de",
    brightWhite: "#ffffff",
};

export class UnsupportedError extends Error {}

async function fetchBytes(url) {
    const res = await fetch(url);
    if (!res.ok) {
        throw new Error(`Could not download ${url} (HTTP ${res.status}).`);
    }

    return new Uint8Array(await res.arrayBuffer());
}

async function loadFiles() {
    const [jwtinfo, token, jwe, key] = await Promise.all([
        fetchBytes("demo/jwtinfo.gz").then(gunzipIfNeeded),
        fetchBytes("demo/token.txt"),
        fetchBytes("demo/jwe.txt"),
        fetchBytes("demo/key.pem"),
    ]);

    const bin = new MemoryFs();
    bin.writeFile("/jwtinfo", jwtinfo, { mode: EXECUTABLE });

    const home = new MemoryFs({
        "token.txt": token,
        "jwe.txt": jwe,
        "key.pem": key,
        ".profile": PROFILE,
    });

    return { [BIN_DIR]: bin, [HOME]: home };
}

function describe(progress) {
    switch (progress.stage) {
        case "download": {
            if (!progress.total) {
                return "Downloading Linux";
            }

            const percent = Math.round(
                (progress.loaded / progress.total) * 100,
            );
            return `Downloading Linux ${percent}%`;
        }
        case "compile":
        case "compiled":
        case "memory":
        case "instantiate":
            return "Preparing";
        case "start":
            return "Booting";
        default:
            return null;
    }
}

function loadCss(href) {
    return new Promise((resolve, reject) => {
        const link = document.createElement("link");
        link.rel = "stylesheet";
        link.href = href;
        link.onload = resolve;
        link.onerror = () => reject(new Error(`Could not load ${href}.`));
        document.head.append(link);
    });
}

async function openTerminal(container) {
    await loadCss("vendor/xterm/xterm.css");

    // xterm measures the font when it opens, so it has to be loaded by then.
    await document.fonts.load(`${FONT_SIZE}px ${FONT_FAMILY}`).catch(() => {});

    const term = new Terminal({
        fontFamily: FONT_FAMILY,
        fontSize: FONT_SIZE,
        lineHeight: 1.2,
        cursorBlink: true,
        screenReaderMode: true,
        theme: THEME,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(container);
    fit.fit();
    new ResizeObserver(() => fit.fit()).observe(container);

    return term;
}

// Keeps a login shell attached to the terminal, and starts a new one when
// the user exits the current one.
function attachShell(vm, term) {
    let shell = null;
    let stopped = false;
    vm.exited.then(() => {
        stopped = true;
    });

    async function open() {
        const pty = await vm.spawn(undefined, [], {
            cols: term.cols,
            rows: term.rows,
        });

        // Input sent before the first prompt is echoed twice, so wait for it.
        let prompted;
        const prompt = new Promise((resolve) => {
            prompted = resolve;
        });
        const output = new WritableStream({
            write: (bytes) => {
                term.write(bytes);
                prompted();
            },
        });
        pty.output.pipeTo(output).catch(() => {});

        const input = term.onData((data) => pty.write(data));
        const resize = term.onResize(({ cols, rows }) =>
            pty.resize(cols, rows),
        );

        pty.ended.then(() => {
            input.dispose();
            resize.dispose();
            shell = null;

            // When all of Linux stopped, no new shell can start.
            if (stopped) {
                return;
            }

            term.write(
                `${NEWLINE}${DIM}The shell exited. Press any key to open a new one.${RESET}${NEWLINE}`,
            );

            const restart = term.onData(() => {
                restart.dispose();
                shell ??= open();
            });
        });

        await prompt;
        return pty;
    }

    shell = open();

    return {
        async run(command) {
            shell ??= open();
            const pty = await shell;
            await pty.write(CLEAR_LINE + command + ENTER);
            term.focus();
        },
    };
}

/**
 * Boots the demo. `ui` holds the elements to drive: screen (the terminal's
 * container), idle (what shows before it starts), setStatus(text) and
 * onStop() (called if Linux stops).
 * Resolves with { run(command) } once the shell is up.
 */
export async function start({ screen, idle, setStatus, onStop }) {
    setStatus("Checking your browser");
    const support = await checkSupport();
    if (!support.ok) {
        throw new UnsupportedError(support.problems.join(" "));
    }

    setStatus("Downloading Linux");
    const mounts = await loadFiles();
    const vm = await createKernel({
        memoryMiB: MEMORY_MIB,
        mounts,
        onProgress: (progress) => {
            const text = describe(progress);
            if (text) {
                setStatus(text);
            }
        },
    });

    idle.hidden = true;
    screen.hidden = false;
    const term = await openTerminal(screen);
    term.write(WELCOME + NEWLINE);

    vm.exited.then(() => {
        setStatus("Stopped");
        term.write(
            `${NEWLINE}${DIM}Linux stopped. Select Restart to start it again.${RESET}${NEWLINE}`,
        );
        onStop();
    });

    const shell = attachShell(vm, term);
    setStatus("Running");
    term.focus();

    return shell;
}
