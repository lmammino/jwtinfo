const COPY_RESET_MS = 1600;
// Set before a restart reload, so the terminal starts again right away.
const AUTOSTART_KEY = "jwtinfo-demo-autostart";
const SUPPORTED_BROWSERS =
    "It works in Chrome and Edge 137+, Firefox 153+ and Safari 27+.";

const SVG_NS = "http://www.w3.org/2000/svg";

// Done swaps the copy icon for a check.
const CopyState = Object.freeze({
    Idle: "idle",
    Done: "done",
});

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

function setCopyLabel(button, text, state) {
    button.querySelector(".copy-label").textContent = text;
    button.classList.toggle("is-done", state === CopyState.Done);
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
            setCopyLabel(button, "Copied", CopyState.Done);
            announcer.textContent = "Copied to the clipboard";
        } catch {
            // Clipboard access can be denied: select the text for a manual copy.
            selectCode(button);
            setCopyLabel(button, "Selected", CopyState.Idle);
            announcer.textContent =
                "Command selected. Copy it with your keyboard.";
        }

        setTimeout(() => {
            setCopyLabel(button, "Copy", CopyState.Idle);
            announcer.textContent = "";
        }, COPY_RESET_MS);
    });
}

// A Phosphor icon from the page's sprite. The label next to it names it.
function icon(name) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", `#i-${name}`);
    svg.append(use);
    return svg;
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
        icons: ["linux"],
        script: `${RELEASE_DOWNLOAD}/jwtinfo-installer.sh`,
        command: `curl --proto '=https' --tlsv1.2 -LsSf ${RELEASE_DOWNLOAD}/jwtinfo-installer.sh | sh`,
    },
    [Os.Windows]: {
        label: "PowerShell installer for Windows",
        icons: ["windows"],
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
    const os = document.createElement("span");
    os.className = "os";
    os.append(...install.icons.map(icon), install.label);

    document.getElementById("hero-install-label").replaceChildren(os, link);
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
        button.querySelector(".btn-label").textContent = "Try again";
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

// Matches --lr in styles.css.
const LENS_RADIUS_EM = 2.3;
// The lens ring's outer radius, relative to its inner (glass) radius.
const LENS_RING = 88 / 72;
// The hero lens rests where it shows the start of the header and claims.
const LENS_REST_CH = 11;
const LENS_INTRO_DELAY_MS = 900;
const LENS_INTRO_MS = 1800;
// Share of the remaining distance the lens covers each frame as it eases:
// quick when following the pointer, slower when it settles after a drop.
const LENS_FOLLOW = 0.2;
const LENS_SETTLE = 0.12;

// An enlarged copy of the hero text, shown inside the lens while it is held
// over the text. Decoration only: hidden, inert and without ids.
function addMagnifier(hero, ground) {
    const copy = hero.querySelector(".intro").cloneNode(true);
    for (const element of copy.querySelectorAll("[id]")) {
        element.removeAttribute("id");
    }

    for (const element of copy.querySelectorAll("a, button, [tabindex]")) {
        element.tabIndex = -1;
    }

    // One page title: the copy's heading becomes a look-alike.
    for (const heading of copy.querySelectorAll("h1")) {
        const title = document.createElement("div");
        title.className = "hero-title";
        title.append(...heading.childNodes);
        heading.replaceWith(title);
    }

    const view = document.createElement("div");
    view.className = "hero-magnify-view";
    view.append(copy);

    const layer = document.createElement("div");
    layer.className = "hero-magnify";
    layer.setAttribute("aria-hidden", "true");
    layer.inert = true;
    layer.append(view);
    ground.before(layer);
}

// The hero lens: one glide along the token on load. A mouse moves it by
// hovering the token; touch by tapping or dragging sideways. Held, it goes
// anywhere in the hero and magnifies the text; dropped, it settles back
// below the text. Reduced motion skips the glide and the easing.
function setupLens() {
    const hero = document.querySelector(".hero");
    const ground = hero?.querySelector(".hero-token");
    if (!ground) {
        return;
    }

    const header = ground.querySelector(".ht-raw .ht-header");
    const glass = ground.querySelector(".ht-lens");
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const lens = { x: 0, y: 0 };
    const target = { x: 0, y: 0 };
    let moved = false;
    let easing = false;
    let rate = LENS_FOLLOW;
    // While the lens is held: where it was grabbed, relative to its center.
    let grip = null;

    addMagnifier(hero, ground);
    ground.classList.add("is-live");

    const radius = () =>
        parseFloat(getComputedStyle(ground).fontSize) * LENS_RADIUS_EM;

    function place(x, y) {
        lens.x = x;
        lens.y = y;
        ground.style.setProperty("--lx", `${x}px`);
        ground.style.setProperty("--ly", `${y}px`);
        hero.style.setProperty("--mx", `${x}px`);
        hero.style.setProperty("--my", `${ground.offsetTop + y}px`);
        hero.style.setProperty("--mr", `${radius()}px`);
        hero.style.setProperty("--magnify-h", `${ground.offsetTop}px`);
    }

    // The band the lens rests in: its ring below the hero text.
    function safe(x, y) {
        return {
            x: Math.min(Math.max(x, 0), ground.clientWidth),
            y: Math.min(Math.max(y, radius() * LENS_RING), ground.clientHeight),
        };
    }

    // Anywhere in the hero, while held.
    function free(x, y) {
        return {
            x: Math.min(Math.max(x, 0), ground.clientWidth),
            y: Math.min(Math.max(y, -ground.offsetTop), ground.clientHeight),
        };
    }

    // Offsets ignore the lines' entrance transform, so this is the final spot.
    function rest() {
        const ch = header.offsetWidth / header.dataset.seg.length;
        return {
            x: header.offsetLeft + ch * LENS_REST_CH,
            y: header.offsetTop + header.offsetHeight,
        };
    }

    function local(event) {
        const box = ground.getBoundingClientRect();
        return { x: event.clientX - box.left, y: event.clientY - box.top };
    }

    function step() {
        if (grip) {
            easing = false;
            return;
        }

        place(
            lens.x + (target.x - lens.x) * rate,
            lens.y + (target.y - lens.y) * rate,
        );
        easing =
            Math.abs(target.x - lens.x) >= 0.5 ||
            Math.abs(target.y - lens.y) >= 0.5;
        if (easing) {
            requestAnimationFrame(step);
        }
    }

    function moveTo(spot, speed) {
        moved = true;
        target.x = spot.x;
        target.y = spot.y;
        rate = speed;
        if (still) {
            place(spot.x, spot.y);
            return;
        }

        if (!easing) {
            easing = true;
            requestAnimationFrame(step);
        }
    }

    const start = rest();
    place(start.x, start.y);
    document.fonts?.ready.then(() => {
        const spot = moved ? safe(lens.x, lens.y) : rest();
        place(spot.x, spot.y);
    });
    addEventListener("resize", () => {
        const spot = moved ? safe(lens.x, lens.y) : rest();
        place(spot.x, spot.y);
    });

    if (!still) {
        const from = -radius() * 2;
        const begin = performance.now() + LENS_INTRO_DELAY_MS;

        function intro(now) {
            if (moved) {
                return;
            }

            const t = Math.min(Math.max((now - begin) / LENS_INTRO_MS, 0), 1);
            const eased = 1 - (1 - t) ** 3;
            const spot = rest();
            place(from + (spot.x - from) * eased, spot.y);
            if (t < 1) {
                requestAnimationFrame(intro);
            }
        }

        requestAnimationFrame(intro);
    }

    // Hover, tap and sideways drags on the token keep the lens in its band.
    // Vertical swipes still scroll the page (touch-action in styles.css).
    function aim(event) {
        if (grip) {
            return;
        }

        const point = local(event);
        moveTo(safe(point.x, point.y), LENS_FOLLOW);
    }

    ground.addEventListener("pointerdown", aim);
    ground.addEventListener("pointermove", aim);

    glass.addEventListener("pointerdown", (event) => {
        event.preventDefault();
        event.stopPropagation();
        glass.setPointerCapture(event.pointerId);
        const point = local(event);
        grip = { x: lens.x - point.x, y: lens.y - point.y };
        moved = true;
        hero.classList.add("is-holding");
    });

    glass.addEventListener("pointermove", (event) => {
        if (!grip) {
            return;
        }

        event.stopPropagation();
        const point = local(event);
        const spot = free(point.x + grip.x, point.y + grip.y);
        place(spot.x, spot.y);
    });

    function drop() {
        if (!grip) {
            return;
        }

        grip = null;
        hero.classList.remove("is-holding");
        moveTo(safe(lens.x, lens.y), LENS_SETTLE);
    }

    glass.addEventListener("pointerup", drop);
    glass.addEventListener("pointercancel", drop);
    glass.addEventListener("lostpointercapture", drop);
}

setupCopy();
setupHeroInstall();
setupOverflowHints();
setupLens();
setupTabs();
setupDemo();
