// The access log of app-01. Names and addresses come from requests, so they are only ever text.
const RESULTS = {
    signed_in: "Signed in",
    wrong_password: "Wrong password",
    blocked: "Refused, address blocked",
    disabled: "Refused, account disabled",
    isolated: "Refused, server isolated",
};
const at = (id) => document.getElementById(id);
let last = "";

function make(tag, text, className = "") {
    const item = document.createElement(tag);
    item.textContent = text;
    item.className = className;
    return item;
}

function show(data) {
    at("feed").textContent = data.connected ? "Connected to the SOC" : "No connection to the SOC";
    at("feed").className = data.connected ? "feed on" : "feed";
    at("blocked").textContent = data.blocked_ips.join(", ") || "None";
    at("disabled").textContent = data.disabled_users.join(", ") || "None";
    at("server").textContent = data.isolated ? "Isolated" : "Online";
    const [newest] = data.events;
    at("now").textContent = newest ? `${RESULTS[newest.result]}: ${newest.source}` : "No request yet";
    at("now").className = newest ? newest.result : "";
    at("marks").replaceChildren(
        ...data.events.slice(0, 120).reverse().map((event) => make("i", "", event.result)),
    );
    at("rows").replaceChildren(
        ...data.events.slice(0, 50).map((event) => {
            const row = make("tr", "");
            row.append(
                make("td", event.at.slice(11, 19)),
                make("td", event.source),
                make("td", event.account || "–"),
                make("td", RESULTS[event.result], event.result),
            );
            return row;
        }),
    );
}

async function load() {
    try {
        const text = await (await fetch("/monitor/events")).text();
        if (text !== last) show(JSON.parse(text));
        last = text;
    } catch {
        at("feed").textContent = "app-01 does not answer";
        at("feed").className = "feed";
        last = "";
    }
    setTimeout(load, 1000);
}
load();
