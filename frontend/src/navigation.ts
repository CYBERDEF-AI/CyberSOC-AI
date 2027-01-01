const FILTERS = "cybersoc-case-filters";

export function pageParams() {
    return new URLSearchParams(window.location.hash.split("?")[1]);
}

export function setPageParams(changes: Record<string, string>) {
    const [path] = window.location.hash.split("?");
    const params = pageParams();
    for (const [key, value] of Object.entries(changes)) {
        if (value) params.set(key, value);
        else params.delete(key);
    }
    const query = params.toString();
    if (path === "#/cases") sessionStorage.setItem(FILTERS, query);
    window.history.replaceState(null, "", `${path || "#/"}${query ? `?${query}` : ""}`);
}

export function backToCases() {
    const query = sessionStorage.getItem(FILTERS) ?? "";
    return `#/cases${query ? `?${query}` : ""}`;
}

export const casePage = (id: string) => `#/cases/${encodeURIComponent(id)}`;
