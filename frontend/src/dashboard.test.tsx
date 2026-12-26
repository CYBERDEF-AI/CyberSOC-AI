import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, test, vi } from "vitest";

import { App } from "./App";
import fixtures from "./fixtures.json";
import { exact } from "./text";
import { RELOAD_MS } from "./useLoad";

type Answer = { status?: number; body?: unknown } | "offline" | Promise<{ body: unknown }>;

const WAITING = fixtures.waiting;
const UNKNOWN = "constructor"; // also the name of something that every object has

/** Answers each address from its list, and repeats the last answer. */
function serve(routes: Record<string, Answer[]>) {
    const all: Record<string, Answer[]> = { "/sandbox": [{ body: fixtures.emptySandbox }], ...routes };
    const fake = vi.fn(async (path: string, _options?: RequestInit) => {
        const answers = all[path];
        if (!answers) throw new Error(`unexpected request: ${path}`);
        const answer = await (answers.length > 1 ? answers.shift()! : answers[0]);
        if (answer === "offline") throw new TypeError("Failed to fetch");
        const { status = 200, body = { detail: "x" } } = answer as { status?: number; body?: unknown };
        return new Response(JSON.stringify(body), { status });
    });
    vi.stubGlobal("fetch", fake);
    return fake;
}

const CASE = "/cases/DEMO-001";
const DECISION = `${CASE}/decision`;
const count = (fake: ReturnType<typeof serve>, path: string) =>
    fake.mock.calls.filter(([called]) => called === path).length;

function open(hash = "#/cases/DEMO-001") {
    window.location.hash = hash;
    return render(<App />);
}

const button = (name: string | RegExp) => screen.getByRole<HTMLButtonElement>("button", { name });
const buttons = () => screen.queryAllByRole("button");

async function choose(name: "Approve" | "Reject") {
    fireEvent.click(await screen.findByRole("button", { name: new RegExp(name) }));
    return screen.getByRole("dialog");
}

async function confirm(name: "Approve" | "Reject") {
    await choose(name);
    fireEvent.click(button(`Yes, ${name.toLowerCase()}`));
}

/** One step for each reload: React schedules the next one only after a step. */
async function reloads(times: number) {
    for (let i = 0; i < times; i++) await act(() => vi.advanceTimersByTimeAsync(RELOAD_MS));
}

describe("case list", () => {
    test("shows the cases, the fake label and the sandbox", async () => {
        serve({ "/cases": [{ body: fixtures.cases }], "/sandbox": [{ body: fixtures.sandbox }] });
        open("");
        const link = await screen.findByRole("link", { name: "DEMO-001" });
        expect(link.getAttribute("href")).toBe("#/cases/DEMO-001");
        expect(screen.getAllByText("FAKE DATA")).toHaveLength(3);
        expect(screen.getAllByText("High")).toHaveLength(3);
        expect(screen.getAllByText("2026-12-20 09:00 UTC")).toHaveLength(3);
        expect(await screen.findByText("192.0.2.98")).toBeTruthy();
        expect(buttons()).toHaveLength(0);
    });

    test("does not call real data fake", async () => {
        serve({ "/cases": [{ body: [{ ...fixtures.cases[0], source: "graph" }] }] });
        open("");
        await screen.findByRole("link", { name: "DEMO-001" });
        expect(screen.queryByText("FAKE DATA")).toBeNull();
    });

    test("says when there is no case", async () => {
        serve({ "/cases": [{ body: [] }] });
        open("");
        expect(await screen.findByText("There is no case yet.")).toBeTruthy();
    });

    test("reloads while a case is running", async () => {
        vi.useFakeTimers();
        const running = [{ ...fixtures.cases[0], status: "running" }];
        const fake = serve({ "/cases": [{ body: running }, { body: fixtures.cases }] });
        open("");
        await act(() => vi.advanceTimersByTimeAsync(0));
        expect(screen.getByText("Running")).toBeTruthy();
        await reloads(5);
        expect(screen.queryByText("Running")).toBeNull();
        expect(count(fake, "/cases")).toBe(2);
    });
});

describe("statuses", () => {
    const labels = [
        ["running", "Running"],
        ["waiting", "Waiting"],
        ["executed", "Executed"],
        ["rejected", "Rejected"],
        ["refused", "Refused"],
        ["failed", "Failed"],
        [UNKNOWN, UNKNOWN],
        ["<b>new</b>", "<b>new</b>"],
    ];

    test.each(labels)("%s is shown, with buttons only when waiting", async (status, label) => {
        serve({ [CASE]: [{ body: { ...WAITING, status } }] });
        open();
        const heading = (await screen.findByRole("heading", { level: 1 })).parentElement!;
        const badge = within(heading).getByText(label);
        expect(badge.className).toBe(
            label === status ? "badge unknown" : `badge status-${status}`,
        );
        expect(buttons()).toHaveLength(status === "waiting" ? 2 : 0);
    });

    test("an unknown status or severity does not break the list", async () => {
        const item = { ...fixtures.cases[0], status: UNKNOWN, severity: "extreme" };
        serve({ "/cases": [{ body: [item] }] });
        open("");
        expect((await screen.findByText(UNKNOWN)).className).toBe("badge unknown");
        expect(screen.getByText("extreme")).toBeTruthy();
    });

    test("a case without a verdict or an action is shown", async () => {
        const empty = { findings: [], verdict: null, proposed_action: null };
        serve({ [CASE]: [{ body: { ...WAITING, ...empty, status: "failed" } }] });
        open();
        expect(await screen.findAllByText("Not available yet.")).toHaveLength(3);
    });
});

describe("running case", () => {
    test("reloads every few seconds and stops when the status changes", async () => {
        vi.useFakeTimers();
        const running = { body: { ...WAITING, status: "running" } };
        const fake = serve({ [CASE]: [running, running, "offline", { body: WAITING }] });
        open();
        await act(() => vi.advanceTimersByTimeAsync(0));
        expect(count(fake, CASE)).toBe(1);
        expect(buttons()).toHaveLength(0);
        await act(() => vi.advanceTimersByTimeAsync(RELOAD_MS));
        expect(count(fake, CASE)).toBe(2);
        await act(() => vi.advanceTimersByTimeAsync(RELOAD_MS)); // one failure does not stop it
        expect(screen.getByRole("alert").textContent).toContain("Not available");
        await act(() => vi.advanceTimersByTimeAsync(RELOAD_MS));
        expect(count(fake, CASE)).toBe(4);
        expect(screen.queryByRole("alert")).toBeNull();
        expect(button(/Approve/)).toBeTruthy();
        await reloads(10);
        expect(count(fake, CASE)).toBe(4);
    });

    test.each(["leaving the page", "logging out"])("stops after %s", async (reason) => {
        vi.useFakeTimers();
        const running = { body: { ...WAITING, status: "running" } };
        const fake = serve({ [CASE]: reason === "logging out" ? [running, { status: 401 }] : [running] });
        const page = open();
        await act(() => vi.advanceTimersByTimeAsync(0));
        if (reason === "leaving the page") page.unmount();
        await reloads(10);
        expect(count(fake, CASE)).toBe(reason === "logging out" ? 2 : 1);
    });
});

describe("decision", () => {
    test("asks first, with the exact action and target", async () => {
        const fake = serve({ [CASE]: [{ body: WAITING }] });
        open();
        const box = await choose("Approve");
        expect(within(box).getByText("block_ip")).toBeTruthy();
        expect(within(box).getByText("192.0.2.98")).toBeTruthy();
        fireEvent.click(button("Cancel"));
        expect(screen.queryByRole("dialog")).toBeNull();
        expect(count(fake, DECISION)).toBe(0);
    });

    test("approve and reject look different", async () => {
        serve({ [CASE]: [{ body: WAITING }] });
        open();
        await choose("Reject");
        expect(button(/✓ Approve/).className).toBe("approve");
        expect(button(/✕ Reject/).className).toBe("reject");
        expect(button("Yes, reject").className).toBe("reject");
    });

    test.each([
        ["Approve", "approve"],
        ["Reject", "reject"],
    ] as const)("%s sends what was shown, and no user", async (name, decision) => {
        const fake = serve({
            [CASE]: [{ body: WAITING }, { body: fixtures.afterExecuted }],
            [DECISION]: [{ body: fixtures.executed }],
        });
        open();
        fireEvent.change(await screen.findByRole("textbox"), { target: { value: " seen " } });
        await confirm(name);
        await waitFor(() => expect(buttons()).toHaveLength(0));
        const [, options] = fake.mock.calls.find(([path]) => path === DECISION)!;
        expect(options!.method).toBe("POST");
        expect(options!.headers).toEqual({ "Content-Type": "application/json" });
        expect(JSON.parse(options!.body as string)).toEqual({
            action: "block_ip",
            target: "192.0.2.98",
            decision,
            comment: "seen",
        });
    });

    test("disables every button while sending, and sends once", async () => {
        let answer!: (value: { body: unknown }) => void;
        const slow = new Promise<{ body: unknown }>((resolve) => (answer = resolve));
        const fake = serve({
            [CASE]: [{ body: WAITING }, { body: fixtures.afterExecuted }],
            [DECISION]: [slow],
        });
        open();
        await choose("Approve");
        const yes = button("Yes, approve");
        fireEvent.click(yes);
        fireEvent.click(yes);
        expect(buttons().map((item) => (item as HTMLButtonElement).disabled)).toEqual(
            Array(4).fill(true),
        );
        fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
        expect(screen.getByRole("dialog")).toBeTruthy();
        await act(async () => answer({ body: fixtures.executed }));
        await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
        expect(count(fake, DECISION)).toBe(1);
    });

    test.each([
        ["Approve", fixtures.executed, "Executed: block_ip 192.0.2.98"],
        ["Reject", fixtures.rejected, "Rejected. Nothing was executed."],
        ["Approve", { ...fixtures.executed, status: UNKNOWN, detail: "d" }, `${UNKNOWN}: d`],
    ] as const)("%s shows the result and reloads", async (name, result, message) => {
        const fake = serve({
            [CASE]: [{ body: WAITING }, { body: { ...fixtures.afterExecuted, status: result.status } }],
            [DECISION]: [{ body: result }],
        });
        open();
        await confirm(name);
        expect((await screen.findByRole("status")).textContent).toBe(message);
        await waitFor(() => expect(buttons()).toHaveLength(0));
        expect([count(fake, CASE), count(fake, "/sandbox")]).toEqual([2, 2]);
    });

    test("refused closes the box and shows the new proposed action", async () => {
        const corrected = { ...WAITING.proposed_action, target: "198.51.100.44" };
        const fake = serve({
            [CASE]: [
                { body: WAITING },
                { body: { ...fixtures.afterRefused, case_id: "DEMO-001", proposed_action: corrected } },
            ],
            [DECISION]: [{ body: fixtures.refused }],
        });
        open();
        await confirm("Approve");
        await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
        expect(screen.getByRole("status").textContent).toBe(
            "Refused, nothing was changed: not a valid target for isolate_host",
        );
        expect(screen.getByRole("heading", { name: "Last attempt" })).toBeTruthy();
        const next = screen.getByRole("status").nextElementSibling; // the message is by the buttons
        expect(next?.contains(button(/Approve/))).toBe(true);
        const box = await choose("Approve");
        expect(within(box).getByText("198.51.100.44")).toBeTruthy();
        expect(within(box).queryByText("192.0.2.98")).toBeNull();
        expect(count(fake, DECISION)).toBe(1);
    });

    test.each([
        [401, "You are not logged in"],
        [403, "not open from the allowed address"],
        [404, "does not exist"],
        [409, "already has a final result"],
        [422, "Nothing was executed"],
        [500, "The result is unknown"],
        [503, "The result is unknown"],
        ["offline", "The result is unknown"],
    ] as const)("%s has a clear message, closes the box and reloads", async (status, message) => {
        const fake = serve({
            [CASE]: [{ body: WAITING }],
            [DECISION]: [status === "offline" ? "offline" : { status, body: { detail: "internal" } }],
        });
        open();
        await confirm("Approve");
        expect((await screen.findByRole("status")).textContent).toContain(message);
        await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
        expect(count(fake, CASE)).toBe(2);
        expect(document.body.textContent).not.toContain("internal");
        expect(button(/Approve/).disabled).toBe(false);
    });

    test("an old case cannot be decided when the reload fails", async () => {
        serve({
            [CASE]: [{ body: WAITING }, { status: 503 }],
            [DECISION]: [{ status: 503 }],
        });
        open();
        await confirm("Approve");
        await waitFor(() => expect(buttons()).toHaveLength(0));
        expect(screen.getByRole("alert").textContent).toContain("Not available");
    });
});

describe("loading errors", () => {
    test.each([
        [401, "Reload the page to log in"],
        [403, "not open from the allowed address"],
        [404, "This case does not exist"],
        [503, "Not available. Try again"],
        ["offline", "Not available. Try again"],
    ] as const)("%s", async (status, message) => {
        serve({ [CASE]: [status === "offline" ? "offline" : { status }] });
        open();
        expect((await screen.findByRole("alert")).textContent).toContain(message);
        expect(screen.getByRole("link", { name: /All cases/ })).toBeTruthy();
    });

    test("a broken address shows the list", async () => {
        serve({ "/cases": [{ body: fixtures.cases }] });
        open("#/cases/%E0%A4%A");
        expect(await screen.findByRole("heading", { name: "Cases" })).toBeTruthy();
    });
});

describe("attacker text", () => {
    const EVIL = `<img src=x onerror="alert(1)"><script>alert(2)</script><a href="javascript:alert(3)">x</a>`;

    /** The same answer with every text replaced. The status stays, so that the buttons show. */
    const poison = (value: unknown, key = ""): unknown => {
        if (typeof value === "string") return key === "status" ? value : EVIL;
        if (Array.isArray(value)) return value.map((item) => poison(item));
        if (value && typeof value === "object")
            return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, poison(v, k)]));
        return value;
    };

    test("is shown as text on both pages and in the box", async () => {
        const item = {
            ...fixtures.afterRefused,
            findings: [{ source: "x", summary: "x", refs: [{ dataset: "x", dataset_version: "x", record_id: "x" }] }],
        };
        const bad = poison(item) as object;
        serve({
            "/cases": [{ body: poison(fixtures.cases) }],
            [CASE]: [{ body: bad }],
            "/sandbox": [{ body: { [EVIL]: [EVIL] } }],
        });
        const clean = () => {
            expect(document.querySelectorAll("img, script, iframe")).toHaveLength(0);
            for (const link of document.querySelectorAll("a"))
                expect(link.getAttribute("href")).toMatch(/^#\//);
        };
        const list = open("");
        expect((await screen.findAllByText(EVIL)).length).toBeGreaterThan(5);
        clean();
        list.unmount();
        open();
        const box = await choose("Approve");
        expect(within(box).getAllByText(EVIL)).toHaveLength(3);
        clean();
    });

    test("hidden characters in a target are visible", () => {
        expect(exact("ws-01\u202e10\u200b")).toBe("ws-01[U+202E]10[U+200B]");
        expect(exact("ws-01.astervale.example")).toBe("ws-01.astervale.example");
    });

    test("no source file can write HTML", () => {
        const sources = import.meta.glob<string>("./**/*.{ts,tsx}", {
            query: "?raw",
            import: "default",
            eager: true,
        });
        const names = Object.keys(sources).filter((name) => !name.includes(".test."));
        expect(names.length).toBeGreaterThan(8);
        for (const name of names)
            expect(sources[name], name).not.toMatch(
                /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write/,
            );
    });
});
