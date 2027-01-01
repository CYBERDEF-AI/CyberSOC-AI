/** The kinds of errors of the agents. */
export const ERRORS: Record<string, string> = {
    api: "The model server gave an error",
    cut: "The answer was too long",
    invalid: "The answer had a wrong format",
    error: "Another error",
};

/** What the agents call. */
export const TOOLS: Record<string, string> = {
    vector: "Document search",
    graph: "Graph search",
    threat_intel: "Threat intelligence search",
    model: "Model call",
};

/** The text for a value, or the value itself if it is a new one. */
export const known = (names: Record<string, string>, value: string) =>
    Object.hasOwn(names, value) ? names[value] : value;

/** What each allowed action is called, and where its result is listed. */
export const ACTIONS: Record<string, { label: string; list: string; done: (target: string) => string }> = {
    block_ip: { label: "Block IP address", list: "blocked_ips", done: (target) => `${target} is blocked` },
    isolate_host: { label: "Isolate host", list: "isolated_hosts", done: (target) => `${target} is isolated` },
    disable_user: { label: "Disable account", list: "disabled_users", done: (target) => `${target} is disabled` },
    open_ticket: { label: "Open ticket", list: "tickets", done: (target) => `Ticket ${target} is open` },
};

/** The lists of active controls: the title of each one, and the name of one entry. */
export const CONTROLS: Record<string, { title: string; one: string; many: string }> = {
    blocked_ips: { title: "Blocked IPs", one: "Blocked IP", many: "blocked IPs" },
    isolated_hosts: { title: "Isolated hosts", one: "Isolated host", many: "isolated hosts" },
    disabled_users: { title: "Disabled accounts", one: "Disabled account", many: "disabled accounts" },
    tickets: { title: "Open tickets", one: "Ticket", many: "open tickets" },
};

/** A decision or a result as one word for the reader. */
export const outcomeLabel = (outcome: string) =>
    outcome === "approve" ? "Approved" : outcome === "reject" ? "Rejected" : words(exact(outcome));

export const actionLabel = (action: string) =>
    Object.hasOwn(ACTIONS, action) ? ACTIONS[action].label : exact(action);

/** 23418 as "23.4 s", and 86898 as "1 min 27 s". */
export function time(ms: number | null): string {
    if (ms === null) return "–";
    if (ms < 1000) return `${ms} ms`;
    const seconds = Math.round(ms / 1000);
    if (seconds < 60) return `${(ms / 1000).toFixed(1)} s`;
    return elapsed(ms);
}

/** Whole seconds, for a clock that counts: "42 s", "3 min 05 s", "2 h 10 min". */
export function elapsed(ms: number): string {
    const seconds = Math.max(0, Math.round(ms / 1000));
    if (seconds < 60) return `${seconds} s`;
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return `${minutes} min ${String(seconds % 60).padStart(2, "0")} s`;
    if (minutes < 2880) return `${Math.floor(minutes / 60)} h ${String(minutes % 60).padStart(2, "0")} min`;
    return `${Math.floor(minutes / 1440)} days`;
}

/** The time of day in UTC, such as "09:00:42". Other text stays as it is. */
export function clock(value: string): string {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toISOString().slice(11, 19);
}

/** "db-01.astervale.example" as "db-01". An address stays whole. */
export const shortHost = (host: string) =>
    /^[\d.:]+$/.test(host) ? host : exact(host).split(".")[0];

/** "2026-12-20T09:00:00Z" as "2026-12-20 09:00 UTC". Other text stays as it is. */
export function utc(value: string, seconds = false): string {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return `${date.toISOString().slice(0, seconds ? 19 : 16).replace("T", " ")} UTC`;
}

/** "false_positive" as "False positive". */
export function words(value: string): string {
    const text = value.replaceAll("_", " ");
    return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Shows hidden characters as codes, so that a target cannot look like another one. */
export function exact(value: string): string {
    return value.replace(
        /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,
        (char) => `[U+${char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}]`,
    );
}
