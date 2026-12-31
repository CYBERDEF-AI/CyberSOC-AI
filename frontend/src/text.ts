/** The kinds of errors of the agents. */
export const ERRORS: Record<string, string> = {
    api: "The model server gave an error",
    cut: "The answer was too long",
    invalid: "The answer had a wrong format",
    error: "Another error",
};

/** What the agents call. */
export const TOOLS: Record<string, string> = {
    vector: "Vector search",
    graph: "Graph search",
    threat_intel: "Threat intelligence search",
    model: "Model call",
};

/** The text for a value, or the value itself if it is a new one. */
export const known = (names: Record<string, string>, value: string) =>
    Object.hasOwn(names, value) ? names[value] : value;

/** 23418 as "23.4 s". */
export function time(ms: number | null): string {
    if (ms === null) return "–";
    return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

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
