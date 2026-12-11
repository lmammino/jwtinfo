const COPY_RESET_MS = 1600;
// Set before a restart reload, so the terminal starts again right away.
const AUTOSTART_KEY = "jwtinfo-demo-autostart";
const SUPPORTED_BROWSERS =
    "It works in Chrome and Edge 137+, Firefox 153+ and Safari 27+.";

const Os = Object.freeze({
    Mac: "mac",
    Windows: "windows",
    Linux: "linux",
});

function detectOs() {
    const platform = (
        navigator.userAgentData?.platform ?? navigator.userAgent
    ).toLowerCase();
    if (platform.includes("win")) {
        return Os.Windows;
    }

    if (platform.includes("mac")) {
        return Os.Mac;
    }

    if (platform.includes("linux")) {
        return Os.Linux;
    }

    return null;
}

function selectCode(button) {
    const code = button.parentElement.querySelector("code");
    const range = document.createRange();
    range.selectNodeContents(code);
    getSelection().removeAllRanges();
    getSelection().addRange(range);
}

function setupCopy() {
    document.addEventListener("click", async (event) => {
        const button = event.target.closest("[data-copy]");
        if (!button) {
            return;
        }

        // A changed button label is not reliably read out, so announce it too.
        const announcer = document.getElementById("copy-announce");

        try {
            await navigator.clipboard.writeText(button.dataset.copy);
            button.textContent = "Copied";
            announcer.textContent = "Copied to the clipboard";
        } catch {
            // Clipboard access can be denied: select the text for a manual copy.
            selectCode(button);
            button.textContent = "Selected";
            announcer.textContent =
                "Command selected. Copy it with your keyboard.";
        }

        setTimeout(() => {
            button.textContent = "Copy";
            announcer.textContent = "";
        }, COPY_RESET_MS);
    });
}

// The hero's one-line install, per OS. The HTML default (Homebrew) covers
// macOS and unknown systems.
const RELEASE_DOWNLOAD =
    "https://github.com/lmammino/jwtinfo/releases/latest/download";

// Pipe-to-shell installers come with a link to the script, so people can
// read it before running it.
const HERO_INSTALL = {
    [Os.Linux]: {
        label: "Install script for Linux",
        script: `${RELEASE_DOWNLOAD}/jwtinfo-installer.sh`,
        command: `curl --proto '=https' --tlsv1.2 -LsSf ${RELEASE_DOWNLOAD}/jwtinfo-installer.sh | sh`,
    },
    [Os.Windows]: {
        label: "PowerShell installer for Windows",
        script: `${RELEASE_DOWNLOAD}/jwtinfo-installer.ps1`,
        command: `irm ${RELEASE_DOWNLOAD}/jwtinfo-installer.ps1 | iex`,
    },
};

function setupHeroInstall() {
    const install = HERO_INSTALL[detectOs()];
    if (!install) {
        return;
    }

    const box = document.getElementById("hero-install");
    box.querySelector("code").textContent = install.command;
    box.querySelector("[data-copy]").dataset.copy = install.command;

    const link = document.createElement("a");
    link.href = install.script;
    link.textContent = "Read the script";
    document
        .getElementById("hero-install-label")
        .replaceChildren(install.label, " ", link);
}

// Marks command boxes whose text is cut off, so they can show a fade that
// says "this scrolls", and lets the keyboard reach them to scroll.
function setupOverflowHints() {
    const observer = new ResizeObserver((entries) => {
        for (const { target } of entries) {
            const clipped = target.scrollWidth > target.clientWidth;
            target.classList.toggle("is-clipped", clipped);

            if (!clipped) {
                target.removeAttribute("tabindex");
                target.removeAttribute("role");
                target.removeAttribute("aria-label");
                continue;
            }

            target.tabIndex = 0;
            target.setAttribute("role", "group");
            target.setAttribute("aria-label", "Command, scrolls sideways");
        }
    });

    for (const code of document.querySelectorAll(".cmd code")) {
        observer.observe(code);
    }
}

// Each tablist (token form, install method) switches its own panels.
function setupTabs() {
    for (const list of document.querySelectorAll('[role="tablist"]')) {
        setupTablist(list);
    }
}

// A tab row that scrolls sideways (phones) brings the selected tab into view
// without scrolling the page, and fades each edge that hides more tabs.
const TAB_INSET_PX = 16;

function revealTab(list, tab) {
    const listBox = list.getBoundingClientRect();
    const tabBox = tab.getBoundingClientRect();
    if (tabBox.right > listBox.right) {
        list.scrollLeft += tabBox.right - listBox.right + TAB_INSET_PX;
    }

    if (tabBox.left < listBox.left) {
        list.scrollLeft -= listBox.left - tabBox.left + TAB_INSET_PX;
    }
}

function markHiddenTabs(list) {
    const update = () => {
        const after = list.scrollLeft + list.clientWidth < list.scrollWidth - 1;
        list.classList.toggle("has-before", list.scrollLeft > 1);
        list.classList.toggle("has-after", after);
    };

    list.addEventListener("scroll", update, { passive: true });
    new ResizeObserver(update).observe(list);
}

function setupTablist(list) {
    markHiddenTabs(list);

    const tabs = [...list.querySelectorAll('[role="tab"]')];

    function select(tab, focus) {
        for (const other of tabs) {
            const selected = other === tab;
            other.setAttribute("aria-selected", String(selected));
            other.tabIndex = selected ? 0 : -1;
            document.getElementById(
                other.getAttribute("aria-controls"),
            ).hidden = !selected;
        }

        revealTab(list, tab);

        if (focus) {
            tab.focus();
        }
    }

    const keys = {
        ArrowRight: (i) => (i + 1) % tabs.length,
        ArrowLeft: (i) => (i - 1 + tabs.length) % tabs.length,
        Home: () => 0,
        End: () => tabs.length - 1,
    };

    for (const tab of tabs) {
        tab.addEventListener("click", () => select(tab, false));
        tab.addEventListener("keydown", (event) => {
            const next = keys[event.key];
            if (!next) {
                return;
            }

            event.preventDefault();
            select(tabs[next(tabs.indexOf(tab))], true);
        });
    }

    const preferred = tabs.find((tab) => tab.dataset.os === detectOs());
    if (preferred) {
        select(preferred, false);
    }
}

function setupDemo() {
    const button = document.getElementById("term-start");
    const note = document.getElementById("term-note");
    const status = document.getElementById("term-status");
    const announcer = document.getElementById("term-announce");
    const restart = document.getElementById("term-restart");

    // The visible status shows download progress; screen readers hear only
    // the stage ("Downloading Linux"), not every percent.
    function setStatus(text) {
        status.textContent = text;
        const stage = text.replace(/\s*\d+%$/, "");
        if (announcer.textContent !== stage) {
            announcer.textContent = stage;
        }
    }
    let demo = null;

    function fail(message) {
        setStatus("Not running");
        note.textContent = message;
        button.disabled = false;
        button.textContent = "Try again";
        demo = null;
    }

    function unsupported(problems) {
        console.info("Live terminal unavailable:", problems);
        setStatus("Not supported");
        note.textContent = `This browser can’t run the terminal yet. ${SUPPORTED_BROWSERS}`;
        button.hidden = true;
    }

    // Loads the terminal code only on demand: it pulls in the kernel.
    async function boot() {
        button.disabled = true;
        const { start, UnsupportedError } = await import("./terminal.js");

        try {
            return await start({
                screen: document.getElementById("term-screen"),
                idle: document.getElementById("term-idle"),
                setStatus,
                onStop: () => {
                    restart.hidden = false;
                },
            });
        } catch (error) {
            if (error instanceof UnsupportedError) {
                unsupported(error.message);
                return null;
            }

            fail(`The terminal could not start: ${error.message}`);
            return null;
        }
    }

    function ensure() {
        demo ??= boot().catch((error) => {
            fail(`The terminal could not load: ${error.message}`);
            return null;
        });
        return demo;
    }

    button.addEventListener("click", ensure);

    // A stopped kernel cannot be booted again in the same page.
    restart.addEventListener("click", () => {
        sessionStorage.setItem(AUTOSTART_KEY, "1");
        location.reload();
    });

    if (sessionStorage.getItem(AUTOSTART_KEY)) {
        sessionStorage.removeItem(AUTOSTART_KEY);
        ensure();
    }

    document.addEventListener("click", async (event) => {
        const example = event.target.closest("[data-run]");
        if (!example) {
            return;
        }

        document.getElementById("term").scrollIntoView({ block: "nearest" });
        const shell = await ensure();
        await shell?.run(example.dataset.run);
    });
}

setupCopy();
setupHeroInstall();
setupOverflowHints();
setupTabs();
setupDemo();
