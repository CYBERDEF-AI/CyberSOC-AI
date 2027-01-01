// The network view of app-01. A line exists only if the server received requests from that address.
// Names and addresses come from requests, so they are only ever text.
const ANSWERS = {
    signed_in: "Signed in",
    wrong_password: "Wrong password",
    not_allowed: "Refused, not IT and Security",
    disabled: "Refused, account disabled",
    computer_isolated: "Refused, computer isolated",
    blocked: "Refused, address blocked",
    isolated: "Refused, server isolated",
};
const REFUSED = ["disabled", "computer_isolated", "blocked", "isolated"];
const ACTIVE = 30; // seconds without a request before a line disappears
const SUSPICIOUS = 3; // wrong passwords in one minute
const still = matchMedia("(prefers-reduced-motion: reduce)");
const at = (id) => document.getElementById(id);
const map = at("map");
const lines = new Map(); // address to its line
const counted = new Map(); // address to its number of requests
let last = "";
let data = null;

function make(tag, text = "", className = "") {
    const item = document.createElement(tag);
    item.textContent = text;
    item.className = className;
    return item;
}

function draw(tag, attributes) {
    const item = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(attributes)) item.setAttribute(name, value);
    return item;
}

const times = (number, one, many = `${one}s`) => `${number} ${number === 1 ? one : many}`;
const short = (host) => host.split(".")[0];

// What one address is doing, in a few words: [tone, text, more].
function describe(source, { host = "", user = "", outside = false }) {
    const refused = source?.refused ? `${times(source.refused, "request")} refused` : "";
    const active = source && source.ago <= ACTIVE;
    if (data.isolated_hosts.includes(host)) return ["cut", "Isolated", refused];
    if (source && data.blocked_ips.includes(source.address)) return ["cut", "Address blocked", refused];
    if (active && source.result === "isolated") return ["cut", "Cannot reach app-01", refused];
    if (active && source.result === "disabled") {
        return ["cut", "Account disabled", user === source.account ? refused : `${source.account}, ${refused}`];
    }
    if (data.disabled_users.includes(user)) return ["cut", "Account disabled", refused];
    if (!active) return ["", source ? "No recent request" : "No request yet", ""];
    if (source.failures >= SUSPICIOUS) {
        return ["warn", "Wrong passwords", `${source.failures} in the last minute`];
    }
    if (source.result === "open" || source.result === "signed_in") {
        if (outside) return ["warn", "Signed in", `as ${source.account}`];
        return ["good", "Connected", user === source.account ? "" : `as ${source.account}`];
    }
    return ["", "Not signed in", ""];
}

function mark(node, source, about) {
    const [tone, text, more] = describe(source, about);
    const state = node.querySelector(".state");
    for (const name of ["good", "warn", "cut"]) node.classList.toggle(name, name === tone);
    const parts = [make("b", text)];
    if (more) parts.push(make("small", more));
    state.replaceChildren(...parts);
    return tone;
}

// An address that is not in the inventory gets its own entry when it sends a request.
function visitors(list, sources, name) {
    const wanted = new Set(sources.map((source) => source.address));
    for (const node of [...list.children]) {
        if (!wanted.has(node.dataset.address)) node.remove();
    }
    for (const source of sources) {
        let node = [...list.children].find((item) => item.dataset.address === source.address);
        if (!node) {
            node = make("li", "", "node");
            node.dataset.address = source.address;
            const who = make("span", "", "who");
            who.append(make("b", name(source)), make("small", source.address));
            node.append(who, make("span", "", "state"));
        }
        list.append(node); // in the order of the addresses
        mark(node, source, { outside: source.outside });
    }
}

// Lines

function place(node, side) {
    const box = node.getBoundingClientRect();
    const frame = map.getBoundingClientRect();
    return [box[side] - frame.left, box.top - frame.top + box.height / 2];
}

function connect() {
    const server = map.querySelector(".node.main");
    const wanted = new Map();
    for (const node of map.querySelectorAll(".node[data-address]:not(.main)")) {
        const source = data.sources.find((item) => item.address === node.dataset.address);
        const tone = ["cut", "warn", "good"].find((name) => node.classList.contains(name));
        if (source && tone && source.ago <= ACTIVE) wanted.set(source.address, [node, tone]);
    }
    for (const [address, line] of lines) {
        if (!wanted.has(address)) {
            line.group.remove();
            lines.delete(address);
        }
    }
    for (const [address, [node, tone]] of wanted) {
        const left = node.closest(".outside") !== null;
        const [x1, y1] = place(node, left ? "right" : "left");
        const [x2, y2] = place(server, left ? "left" : "right");
        const middle = (x1 + x2) / 2;
        let line = lines.get(address);
        if (!line) {
            line = { group: draw("g", {}), path: draw("path", { pathLength: 100 }) };
            line.cross = draw("path", { d: "M-6-6 6 6M6-6-6 6", class: "cross" });
            line.group.append(line.path, line.cross);
            at("lines").append(line.group);
            lines.set(address, line);
        }
        line.group.setAttribute("class", tone);
        line.path.setAttribute("d", `M${x1} ${y1}C${middle} ${y1} ${middle} ${y2} ${x2} ${y2}`);
        // Near the computer, so that the crosses of two lines never meet at the server.
        line.stop = line.path.getTotalLength() * 0.3;
        const { x, y } = line.path.getPointAtLength(line.stop);
        line.cross.setAttribute("transform", `translate(${x} ${y})`);
    }
}

// One dot for each new request. It stops where the SOC cut the line.
function send(address) {
    const line = lines.get(address);
    if (!line || still.matches || document.hidden) return;
    const dot = draw("circle", { r: 4 });
    line.group.append(dot);
    const end = line.group.classList.contains("cut") ? line.stop : line.path.getTotalLength();
    const started = performance.now();
    const step = (now) => {
        const part = Math.min((now - started) / 700, 1);
        const { x, y } = line.path.getPointAtLength(end * part);
        dot.setAttribute("cx", x);
        dot.setAttribute("cy", y);
        if (part < 1 && dot.isConnected) requestAnimationFrame(step);
        else dot.remove();
    };
    requestAnimationFrame(step);
}

// Text

function summary() {
    if (data.isolated) return ["cut", "app-01 is isolated. Nobody can use the employee portal."];
    const [change] = data.changes;
    const inventory = [...map.querySelectorAll(".inside .node[data-host]")];
    const connected = inventory.filter((node) => node.classList.contains("good")).length;
    const rest = `${times(connected, "computer")} can still use the portal.`;
    if (change) {
        const time = `${change.at.slice(11, 19)} UTC`;
        const what = {
            blocked_ips: `The address ${change.target} was blocked`,
            disabled_users: `The account ${change.target} was disabled`,
            isolated_hosts: `${short(change.target)} was isolated`,
        }[change.kind];
        return ["cut", `${what} at ${time}. ${rest}`];
    }
    const warnings = map.querySelectorAll(".node.warn").length;
    if (warnings) return ["warn", `${times(warnings, "connection needs", "connections need")} attention.`];
    return ["good", `${times(connected, "computer")} connected. Nothing needs attention.`];
}

function log() {
    const show = document.querySelector("input[name=show]:checked").value;
    const wanted = (event) =>
        !show || (show === "refused" ? event.result.match(/^(signed_in|wrong_password)$/) === null : event.result === show);
    const names = new Map();
    for (const node of map.querySelectorAll(".node[data-host]")) names.set(node.dataset.address, short(node.dataset.host));
    const rows = data.events.filter(wanted).slice(0, 15).map((event) => {
        const row = make("tr");
        const name = names.get(event.source);
        row.append(
            make("td", event.at.slice(11, 19)),
            make("td", name ? `${event.source} (${name})` : event.source),
            make("td", event.account || "–"),
            make("td", ANSWERS[event.result], event.result),
        );
        return row;
    });
    if (!rows.length) {
        const cell = make("td", "No request of this kind yet", "empty");
        cell.colSpan = 4;
        rows.push(make("tr"));
        rows[0].append(cell);
    }
    at("rows").replaceChildren(...rows);
}

function show() {
    at("feed").textContent = data.connected ? "Connected to the SOC" : "No connection to the SOC";
    at("feed").className = data.connected ? "feed on" : "feed";
    const known = new Set();
    for (const node of map.querySelectorAll(".node[data-host]")) {
        const { address, host, user } = node.dataset;
        known.add(address);
        if (node.classList.contains("main")) {
            node.classList.toggle("cut", data.isolated);
            node.classList.toggle("good", !data.isolated);
            node.querySelector(".state").replaceChildren(make("b", data.isolated ? "Isolated" : "Online"));
        } else {
            mark(node, data.sources.find((source) => source.address === address), { host, user });
        }
    }
    const others = data.sources.filter((source) => !known.has(source.address));
    const recent = others.filter((source) => source.ago <= ACTIVE * 4 && source.result !== "visit");
    recent.sort((a, b) => a.address.localeCompare(b.address, "en", { numeric: true }));
    visitors(at("outside"), recent.filter((source) => source.outside).slice(-4), () => "Unknown device");
    const inside = recent.filter((source) => !source.outside).slice(-2);
    at("others").hidden = !inside.length;
    visitors(at("others").querySelector("ul"), inside, (source) =>
        source.address === data.viewer ? "This browser" : "Unknown device");
    for (const kind of ["disabled_users", "isolated_hosts", "blocked_ips"]) {
        at(kind).textContent = data[kind].map((item) => (kind === "isolated_hosts" ? short(item) : item)).join(", ") || "None";
        at(kind).className = data[kind].length ? "on" : "";
    }
    connect();
    const [tone, text] = summary();
    if (at("now").textContent !== text) at("now").textContent = text;
    at("now").className = tone;
    for (const source of data.sources) {
        if (source.requests > (counted.get(source.address) ?? source.requests)) send(source.address);
        counted.set(source.address, source.requests);
    }
    log();
}

async function load() {
    try {
        const answer = await fetch("/monitor/events");
        if (answer.status === 401) return location.reload(); // the session ended: sign in again
        if (!answer.ok) throw new Error(answer.status);
        const text = await answer.text();
        if (text !== last) {
            data = JSON.parse(text);
            show();
        }
        last = text;
    } catch {
        at("feed").textContent = "app-01 does not answer";
        at("feed").className = "feed";
        last = "";
    }
    setTimeout(load, 1000);
}

for (const choice of document.querySelectorAll("input[name=show]")) choice.addEventListener("change", () => data && log());
new ResizeObserver(() => data && connect()).observe(map);
load();
