/** "2026-12-20T09:00:00Z" as "2026-12-20 09:00 UTC". Other text stays as it is. */
export function utc(value: string): string {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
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
