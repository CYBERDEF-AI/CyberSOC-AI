import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, test, vi } from "vitest";

import type { CaseDetail, TraceRow } from "./api";
import { App } from "./App";
import { stages } from "./components/Progress";
import fixtures from "./fixtures.json";
import { exact } from "./text";
import { RELOAD_MS } from "./useLoad";

type Answer = { status?: number; body?: unknown } | "offline" | Promise<{ body: unknown }>;

const WAITING = fixtures.waiting;
/** A case that has just started: no step has an answer yet. */
const STARTED = { ...WAITING, status: "running", triage: null, findings: [], verdict: null, proposed_action: null };
const UNKNOWN = "constructor"; // also the name of something that every object has

/** Answers each address from its list, and repeats the last answer. */
function serve(routes: Record<string, Answer[]>) {
    const all: Record<string, Answer[]> = {
        "/sandbox": [{ body: fixtures.emptySandbox }],
        "/cases": [{ body: [] }],
        "/alerts": [{ body: [] }],
        "/monitoring": [{ body: fixtures.monitoring }],
        [TRACE]: [{ body: { ...fixtures.trace, rows: [] } }],
        ...routes,
    };
    const fake = vi.fn(async (path: string, options?: RequestInit) => {
        // The list of cases and the start of a case have the same address.
        const answers = all[path === "/cases" && options?.method === "POST" ? START : path];
        if (!answers) throw new Error(`unexpected request: ${path}`);
        const answer = await (answers.length > 1 ? answers.shift()! : answers[0]);
        if (answer === "offline") throw new TypeError("Failed to fetch");
        const { status = 200, body = { detail: "x" } } = answer as { status?: number; body?: unknown };
        return new Response(JSON.stringify(body), { status });
    });
    vi.stubGlobal("fetch", fake);
    return fake;
}

const START = "POST /cases";
const CASE = "/cases/DEMO-001";
const DECISION = `${CASE}/decision`;
const TRACE = `${CASE}/trace`;
const count = (fake: ReturnType<typeof serve>, path: string) =>
    fake.mock.calls.filter(([called]) => called === path).length;

function open(hash = "#/cases/DEMO-001") {
    window.history.replaceState(null, "", hash || "#/");
    return render(<App />);
}

const button = (name: string | RegExp) => screen.getByRole<HTMLButtonElement>("button", { name });
const buttons = () => screen.queryAllByRole<HTMLButtonElement>("button").filter((item) =>
    item.matches(".approve, .reject") || item.closest("dialog"),
);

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
    test("shows the cases, and the label of test data", async () => {
        serve({ "/cases": [{ body: fixtures.cases }] });
        open("#/cases");
        const link = await screen.findByRole("link", { name: "DEMO-001" });
        expect(link.getAttribute("href")).toBe("#/cases/DEMO-001");
        expect(screen.getAllByText("Test data")).toHaveLength(4);
        expect(within(screen.getByRole("table")).getAllByText("High")).toHaveLength(4);
        expect(screen.getAllByText("2026-12-20 09:00 UTC")).toHaveLength(4);
        expect(screen.queryByText("Not searched")).toBeNull();
        expect(button("Start case")).toBeTruthy();
    });

    test("does not call real data fake", async () => {
        serve({ "/cases": [{ body: [{ ...fixtures.cases[0], case_id: "DEMO-001", source: "graph" }] }] });
        open("#/cases");
        await screen.findByRole("link", { name: "DEMO-001" });
        expect(screen.queryByText("Test data")).toBeNull();
    });

    test("says when there is no case", async () => {
        serve({ "/cases": [{ body: [] }] });
        open("#/cases");
        expect(await screen.findByText(/There is no case yet/)).toBeTruthy();
    });

    test("filters the queue by case text and status without another API request", async () => {
        const fake = serve({ "/cases": [{ body: fixtures.cases }] });
        open("#/cases");
        await screen.findByRole("link", { name: "DEMO-001" });
        fireEvent.change(screen.getByRole("searchbox", { name: "Search cases" }), {
            target: { value: "demo-001" },
        });
        expect(screen.getByRole("link", { name: "DEMO-001" })).toBeTruthy();
        expect(screen.queryByRole("link", { name: "DEMO-002" })).toBeNull();
        fireEvent.click(button(/^Investigation failed/));
        expect(screen.getByText("No matching cases")).toBeTruthy();
        expect(count(fake, "/cases")).toBe(1);
    });

    test("reloads while a case is running", async () => {
        vi.useFakeTimers();
        const running = [{ ...fixtures.cases[0], status: "running" }];
        const fake = serve({ "/cases": [{ body: running }, { body: fixtures.cases }] });
        open("#/cases");
        await act(() => vi.advanceTimersByTimeAsync(0));
        expect(screen.getByText("Investigating", { selector: ".badge" })).toBeTruthy();
        await act(() => vi.advanceTimersByTimeAsync(10000));
        expect(screen.queryByText("Investigating", { selector: ".badge" })).toBeNull();
        expect(count(fake, "/cases")).toBe(2);
    });
});

describe("knowledge graph", () => {
    const address = (name: string) => `/graph?name=${encodeURIComponent(name)}`;
    const search = (name: string) => {
        fireEvent.change(screen.getByLabelText("Host or user"), { target: { value: name } });
        fireEvent.click(button("Search"));
    };

    test("opens from the header and shows the connections", async () => {
        serve({ "/cases": [{ body: [] }], [address("ws-01")]: [{ body: fixtures.graph }] });
        open("#/cases");
        const link = screen.getByRole("link", { name: "Knowledge graph" });
        expect(link.getAttribute("href")).toBe("#/graph");
        await act(async () => {
            window.history.replaceState(null, "", "#/graph");
            window.dispatchEvent(new HashChangeEvent("hashchange"));
        });
        search(" ws-01 ");
        expect(await screen.findByRole("heading", { name: /ws-01\.astervale\.example/ })).toBeTruthy();
        fireEvent.click(button("Table view"));
        expect(screen.getAllByRole("row")).toHaveLength(fixtures.graph.rows.length + 1);
        expect(screen.getByText("nadia.benali")).toBeTruthy();
        expect(screen.getByText("2026-07-01 00:00 UTC")).toBeTruthy();
        expect(screen.getByText("Test data")).toBeTruthy();
        expect(screen.queryByText(/More results exist/)).toBeNull();
    });

    test("lets the user choose between several names", async () => {
        serve({
            [address("both")]: [{ body: fixtures.graphSeveral }],
            [address("ws-01.astervale.example")]: [{ body: { ...fixtures.graph, source: "graph", more: true } }],
        });
        open("#/graph");
        search("both");
        fireEvent.click(await screen.findByRole("button", { name: "ws-01.astervale.example" }));
        expect(await screen.findByText(/More results exist/)).toBeTruthy();
        expect(screen.queryByText(/Several names/)).toBeNull();
        expect(screen.queryByText("Test data")).toBeNull();
    });

    test("says when nothing is found, and sends no empty search", async () => {
        const fake = serve({ [address("ws-99")]: [{ body: fixtures.graphNothing }] });
        open("#/graph");
        search("  ");
        expect(fake.mock.calls.filter(([path]) => path.startsWith("/graph"))).toHaveLength(0);
        search("ws-99");
        expect(await screen.findByText("No host or user has this name.")).toBeTruthy();
    });

    test.each([
        [503, /Check the graph service, then search again/],
        [429, /Too many searches/],
        [500, /The search failed/],
        [401, /not logged in/],
    ])("explains an error %i without the text of the server", async (status, message) => {
        const failed = { status, body: { detail: "bolt://secret" } };
        serve({ [address("ws-01")]: [failed, { body: fixtures.graph }] });
        open("#/graph");
        search("ws-01");
        expect((await screen.findByRole("alert")).textContent).toMatch(message);
        expect(screen.queryByText(/secret/)).toBeNull();
        search("ws-01"); // the next search works
        expect(await screen.findByRole("button", { name: "Nadia Benali" })).toBeTruthy();
        expect(screen.queryByRole("alert")).toBeNull();
    });

    test("a slow old answer does not replace a newer one", async () => {
        let finish = (_: { body: unknown }) => {};
        const slow = new Promise<{ body: unknown }>((resolve) => (finish = resolve));
        serve({ [address("old")]: [slow], [address("new")]: [{ body: fixtures.graph }] });
        open("#/graph");
        search("old");
        search("new");
        await screen.findByRole("button", { name: "Nadia Benali" });
        await act(async () => finish({ body: fixtures.graphNothing }));
        expect(screen.getByRole("button", { name: "Nadia Benali" })).toBeTruthy();
    });

    test("shows the text of a record as text", async () => {
        const evil = "<img src=x onerror=alert(1)>";
        const row = { relation: evil, kind: evil, name: evil, detail: evil, valid_until: evil };
        const body = { source: "graph", matches: [{ name: evil, kind: "host" }], rows: [row], more: false };
        serve({ [address("x")]: [{ body }] });
        open("#/graph");
        search("x");
        fireEvent.click(await screen.findByRole("button", { name: "Table view" }));
        expect((await screen.findAllByText(evil)).length).toBe(7);
        expect(document.querySelectorAll("img")).toHaveLength(0);
    });
});

describe("statuses", () => {
    const labels = [
        ["running", "Investigating"],
        ["waiting", "Awaiting approval"],
        ["executed", "Executed"],
        ["rejected", "Rejected"],
        ["refused", "Action refused"],
        ["failed", "Investigation failed"],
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
        open("#/cases");
        expect((await screen.findByText(UNKNOWN)).className).toBe("badge unknown");
        expect(screen.getByText("extreme")).toBeTruthy();
    });

    test("a case without a verdict or an action is shown", async () => {
        const empty = { triage: null, findings: [], verdict: null, proposed_action: null };
        serve({ [CASE]: [{ body: { ...WAITING, ...empty, status: "failed" } }] });
        open();
        expect(await screen.findAllByText("Not available.")).toHaveLength(4);
    });
});

describe("trace", () => {
    const [started] = fixtures.trace.rows;
    const nothing = Object.fromEntries(Object.keys(started.versions).map((name) => [name, null]));
    const row = (values: object) => ({
        ...started,
        ...{ name: null, duration_ms: 1500, results: null, error: null, outcome: null },
        ...{ versions: nothing },
        ...values,
    });
    /** The cells of each row, without the time. */
    async function cells(trace: object) {
        serve({ [CASE]: [{ body: fixtures.afterExecuted }], [TRACE]: [{ body: trace }] });
        open();
        fireEvent.click(await screen.findByRole("button", { name: "Trace" }));
        const table = await screen.findByRole("table", { name: "Trace" });
        const rows = within(table).getAllByRole("row").slice(1);
        return rows.map((item) => [...item.children].slice(1).map((cell) => cell.textContent));
    }

    test("shows a real trace in the order of the API", async () => {
        const rows = await cells(fixtures.trace);
        expect(rows.map(([what]) => what)).toEqual([
            "Case started",
            "Triage",
            "Model call",
            "Investigation",
            "Response",
            "Model call",
            "Waiting for a decision",
            "Decision",
            "Approval",
            "Execute",
        ]);
        expect(rows[7].slice(1, 3)).toEqual(["waited 23.4 s", "Approved"]);
        expect(rows[9][2]).toBe("Executed");
        expect(screen.getByText("2026-12-26 12:00:00 UTC")).toBeTruthy();
        expect(screen.queryByText(/older than the trace/)).toBeNull();
    });

    test("shows searches, versions and errors", async () => {
        const model = { prompt: "rag-v2", prompt_sha256: "1".repeat(64), model: "qwen" };
        const search = { corpus: "corpus-1", retriever: "graph-0.7.0", index: "graph-042d" };
        const rows = await cells({
            ...fixtures.trace,
            rows: [
                row({ kind: "search", name: "graph", results: 20, versions: { ...nothing, ...search } }),
                row({ kind: "search", name: "vector", results: 1 }),
                row({ kind: "search", name: "threat_intel", results: 100 }),
                row({ kind: "search", name: "vector", error: "ServiceUnavailable" }),
                row({ kind: "model", error: "cut", versions: { ...nothing, ...model } }),
                row({ kind: "blocked", outcome: "target_not_in_alert", duration_ms: null }),
                row({ kind: "not_ready", duration_ms: null }),
                row({ kind: "decision", outcome: "reject", duration_ms: 3 * 3600_000 }),
                row({ kind: UNKNOWN, error: UNKNOWN }),
            ],
        });
        const missing = "Corpus not recordedIndex not recorded, retriever not recorded";
        const prompt = "Prompt rag-v2, hash 111111111111Model qwen, digest not recorded";
        expect(rows).toEqual([
            ["Graph search", "1.5 s", "20 results", "Corpus corpus-1Index graph-042d, retriever graph-0.7.0"],
            ["Document search", "1.5 s", "1 result", missing],
            ["Threat intelligence search", "1.5 s", "100 results", missing],
            ["Document search", "1.5 s", "ServiceUnavailable", missing],
            ["Model call", "1.5 s", "The answer was too long", prompt],
            ["Approval blocked", "–", "The alert does not name the target", ""],
            ["Model not ready", "–", "The case failed before its first step", ""],
            ["Decision", "waited 3.0 h", "Rejected", "Commit not recorded"],
            [UNKNOWN, "1.5 s", UNKNOWN, ""],
        ]);
    });

    test("an old case says what is not recorded", async () => {
        const decision = row({ kind: "decision", outcome: "approve", duration_ms: null });
        const [shown] = await cells({ ...fixtures.trace, recorded: false, rows: [decision] });
        expect(shown[1]).toBe("waiting time not recorded");
        expect(screen.getByText(/older than the trace/).textContent).toContain("not recorded");
    });

    test("a trace that cannot load does not hide the case", async () => {
        serve({ [CASE]: [{ body: WAITING }], [TRACE]: [{ status: 503 }] });
        open();
        fireEvent.click(await screen.findByRole("button", { name: "Trace" }));
        expect(await screen.findByText(/The trace is not available/)).toBeTruthy();
        expect(button(/Approve/)).toBeTruthy();
    });

    test("loads again after a blocked approval", async () => {
        const fake = serve({
            [CASE]: [{ body: WAITING }],
            [DECISION]: [{ status: 409, body: { detail: "Approve is blocked" } }],
        });
        open();
        fireEvent.click(await screen.findByRole("button", { name: "Trace" }));
        expect(await screen.findByText("Not recorded.")).toBeTruthy();
        expect(count(fake, TRACE)).toBe(1);
        await confirm("Approve");
        await waitFor(() => expect(count(fake, TRACE)).toBe(2));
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
        expect(screen.queryByRole("button", { name: /Approve|Reject/ })).toBeNull();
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
        expect(button("Approve").className).toBe("approve");
        expect(button("Reject").className).toBe("reject");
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

    test("refused is final", async () => {
        const fake = serve({
            [CASE]: [
                { body: WAITING },
                { body: { ...fixtures.afterRefused, case_id: "DEMO-001" } },
            ],
            [DECISION]: [{ body: fixtures.refused }],
        });
        open();
        await confirm("Approve");
        await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
        expect(screen.getByRole("status").textContent).toBe(
            "Refused, nothing was changed: not a valid target for isolate_host. " +
                "This case is closed. To try again, start the alert again.",
        );
        expect(screen.queryByRole("button", { name: /Approve|Reject/ })).toBeNull();
        expect(screen.getByRole("heading", { name: "Result" })).toBeTruthy();
        expect(count(fake, DECISION)).toBe(1);
    });

    test("a changed action is shown after a conflict", async () => {
        const corrected = { ...WAITING.proposed_action, target: "198.51.100.44" };
        const fake = serve({
            [CASE]: [{ body: WAITING }, { body: { ...WAITING, proposed_action: corrected } }],
            [DECISION]: [{ status: 409 }],
        });
        open();
        await confirm("Approve");
        await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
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
        [409, "already decided, or its action changed"],
        [422, "Nothing was executed"],
        [500, "The result is unknown"],
        [503, "The result is unknown"],
        ["offline", "The result is unknown"],
    ] as const)("%s has a clear message, closes the box and reloads", async (status, message) => {
        const fake = serve({
            [CASE]: [{ body: WAITING }],
            [DECISION]: [status === "offline" ? "offline" : { status, body: { detail: status === 409 ? null : "secret-path" } }],
        });
        open();
        await confirm("Approve");
        expect((await screen.findByRole("status")).textContent).toContain(message);
        await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
        expect(count(fake, CASE)).toBe(2);
        expect(document.body.textContent).not.toContain("secret-path");
        expect(button(/Approve/).disabled).toBe(false);
    });

    test("a blocked approve shows the reason of the API, and reject stays possible", async () => {
        const detail = "Approve is blocked: <b>reason</b>";
        serve({ [CASE]: [{ body: WAITING }], [DECISION]: [{ status: 409, body: { detail } }] });
        open();
        await confirm("Approve");
        const message = (await screen.findByRole("status")).textContent;
        expect(message).toBe(`Nothing was changed. ${detail}`); // plain text, never HTML
        await waitFor(() => expect(button(/Reject/).disabled).toBe(false));
    });

    test("the warnings come before the buttons, and both buttons still work", async () => {
        const warnings = ["Only E3 does. <b>Check</b>", "This isolates the host."];
        serve({ [CASE]: [{ body: { ...WAITING, warnings } }] });
        open();
        const section = within(await screen.findByRole("region", { name: "Your decision" }));
        const shown = section.getAllByRole("listitem");
        expect(shown.map((item) => item.textContent)).toEqual(warnings); // plain text, never HTML
        const after = shown[1].compareDocumentPosition(button(/Approve/));
        expect(after & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
        expect([button(/Approve/).disabled, button(/Reject/).disabled]).toEqual([false, false]);
    });

    test.each([[[]], [["A warning."]]])("the page never calls an answer safe: %j", async (warnings) => {
        serve({ [CASE]: [{ body: { ...WAITING, warnings } }] });
        open();
        expect(await screen.findByText("No warning does not mean the answer is safe.")).toBeTruthy();
        expect(screen.queryAllByText("Check before you decide")).toHaveLength(warnings.length);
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

describe("a failed case whose action ran", () => {
    test("has a label in the list, and only that case", async () => {
        const item = (case_id: string, status: string, action_executed: boolean) => ({
            ...fixtures.cases[0],
            case_id,
            status,
            action_executed,
        });
        const cases = [item("A", "failed", true), item("B", "failed", false), item("C", "executed", true)];
        serve({ "/cases": [{ body: cases }] });
        open("#/cases");
        const [label] = await screen.findAllByText("Action executed");
        const row = within(label.closest("tr")!);
        expect(row.getByRole("link", { name: "A" })).toBeTruthy();
        expect(row.getByText("Investigation failed")).toBeTruthy();
    });

    test.each([false, true])("says so without its record (damaged: %s)", async (damaged) => {
        const lost = { action_executed: true, execution_result: null, decided: null, damaged };
        serve({ [CASE]: [{ body: { ...fixtures.failed, ...lost } }] });
        open();
        const text = (await screen.findByText(/^The action of this case was executed/)).textContent;
        expect(text).toContain("its details cannot be read");
        expect(text).toContain("cannot be started again");
        expect(document.body.textContent).not.toContain("start the alert again");
    });
});

describe("the decision record and damaged cases", () => {
    test("the result says who decided, what and why, as plain text", async () => {
        const comment = `<img src=x onerror="alert(1)"> false alarm`;
        const decided = { decision: "reject", decided_by: "<b>sara</b>", comment };
        serve({ [CASE]: [{ body: { ...fixtures.afterExecuted, decided } }] });
        open();
        const result = (await screen.findByRole("heading", { name: "Result" })).parentElement!;
        expect(within(result).getByText("Rejected")).toBeTruthy();
        expect(within(result).getByText("<b>sara</b>")).toBeTruthy();
        expect(within(result).getByText(comment)).toBeTruthy();
        expect(result.querySelectorAll("img, b")).toHaveLength(0);
    });

    test("the real record is shown, and a missing one is not hidden", async () => {
        serve({ [CASE]: [{ body: fixtures.afterExecuted }] });
        const page = open();
        expect(await screen.findByText("analyst1")).toBeTruthy();
        expect(screen.getByText("Seen in the firewall log.")).toBeTruthy();
        page.unmount();
        serve({ [CASE]: [{ body: { ...fixtures.afterExecuted, decided: null } }] });
        open();
        expect(await screen.findByText("The record of the decision cannot be read.")).toBeTruthy();
    });

    test("a waiting case has no result", async () => {
        serve({ [CASE]: [{ body: WAITING }] });
        open();
        await screen.findByRole("heading", { name: "Findings" });
        expect(screen.queryByRole("heading", { name: "Result" })).toBeNull();
    });

    const DAMAGED = {
        ...WAITING,
        status: "failed",
        damaged: true,
        triage: null,
        findings: [],
        verdict: null,
        proposed_action: null,
    };

    test.each([
        ["with its alert", WAITING.input, WAITING.input.alert.title],
        ["without its alert", null, "This case cannot be read"],
    ])("a damaged case %s has a general message and no buttons", async (_, input, title) => {
        serve({ [CASE]: [{ body: { ...DAMAGED, input } }] });
        open();
        expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe(title);
        expect(screen.getByText(/damaged, or does not fit/)).toBeTruthy();
        expect(screen.queryByText(/This case failed/)).toBeNull();
        expect(screen.queryByRole("button", { name: /Approve|Reject/ })).toBeNull();
    });

    test("a damaged case does not break the list", async () => {
        const lost = { title: null, host: null, detected_at: null, severity: null };
        const damaged = { ...fixtures.cases[0], ...lost, case_id: "BAD-1", status: "failed" };
        serve({ "/cases": [{ body: [damaged, ...fixtures.cases] }] });
        open("#/cases");
        expect(await screen.findByRole("link", { name: "BAD-1" })).toBeTruthy();
        expect(screen.getByText("This case cannot be read.")).toBeTruthy();
        expect(screen.getByRole("link", { name: "DEMO-001" })).toBeTruthy();
    });
});

describe("what was searched, and what failed", () => {
    const EMPTY = ["rag", "kg", "threat_intel"].map((source, index) => ({
        id: `F${index + 1}`,
        source,
        status: "not_applicable",
        summary: "Not searched: this part is not connected yet.",
        refs: [],
        flags: [],
    }));

    test("a real case without a search says so on both pages", async () => {
        const real = { source: "graph", not_searched: true };
        serve({
            "/cases": [{ body: [{ ...fixtures.cases[0], ...real }] }],
            [CASE]: [{ body: { ...WAITING, ...real, findings: EMPTY } }],
        });
        const list = open("#/cases");
        expect(await screen.findByText("Not searched")).toBeTruthy();
        list.unmount();
        open();
        expect(await screen.findByText("Not searched")).toBeTruthy();
        expect(screen.getByText("Nothing was searched.").parentElement!.textContent).toContain(
            "uses only the alert and its initial evidence",
        );
        expect(screen.getAllByText(/^Not searched: this part/)).toHaveLength(3);
        expect(screen.queryByText("Test data")).toBeNull();
        expect(button(/Approve/)).toBeTruthy();
    });

    test("a searched case does not say it", async () => {
        serve({ [CASE]: [{ body: { ...WAITING, source: "graph" } }] });
        open();
        await screen.findByRole("heading", { name: "Findings" });
        expect(screen.queryByText("Not searched")).toBeNull();
        expect(screen.queryByText("Nothing was searched.")).toBeNull();
    });

    test("a finding with signs of a prompt injection has a warning", async () => {
        const [finding] = WAITING.findings;
        const findings = [{ ...finding, flags: ["ignore-instructions"] }];
        serve({ [CASE]: [{ body: { ...WAITING, findings } }] });
        open();
        expect((await screen.findByText(/Do not trust this text/)).textContent).toContain(
            "ignore-instructions",
        );
    });

    test.each([
        [null, "The reason is in the log of the server.*start the alert again"],
        [fixtures.executed, "This case failed after its action ran.*cannot be started again"],
    ])("a failed case is explained", async (result, message) => {
        serve({ [CASE]: [{ body: { ...fixtures.failed, execution_result: result } }] });
        open();
        expect(await screen.findByText(new RegExp(message))).toBeTruthy();
        expect(screen.getByText("Fake triage, no model was called.")).toBeTruthy();
        expect(screen.queryByRole("button", { name: /Approve|Reject/ })).toBeNull();
    });
});

describe("start a case", () => {
    const ALERTS = fixtures.alerts.map((item) => ({ ...item, can_start: item.alert_id !== "DEMO-002" }));

    async function openAlerts() {
        open("#/cases");
        fireEvent.click(await screen.findByRole("button", { name: "Start case" }));
        await screen.findByRole("button", { name: "Start DEMO-001" });
    }

    const starts = (fake: ReturnType<typeof serve>) =>
        fake.mock.calls.filter(([path, options]) => path === "/cases" && options?.method === "POST");

    test("shows the alerts, and starts one only once", async () => {
        const started = { ...fixtures.cases[0], case_id: "DEMO-001", status: "running" };
        let answer!: (value: { body: unknown }) => void;
        const slow = new Promise<{ body: unknown }>((resolve) => (answer = resolve));
        const fake = serve({
            "/alerts": [{ body: ALERTS }],
            [START]: [slow],
            [CASE]: [{ body: STARTED }],
        });
        await openAlerts();
        expect(screen.queryByRole("button", { name: "Start DEMO-002" })).toBeNull();
        expect(screen.getByText("Already started")).toBeTruthy();
        expect(starts(fake)).toHaveLength(0);
        fireEvent.click(button("Start DEMO-001"));
        fireEvent.click(button("Start DEMO-001"));
        expect(button("Start DEMO-003").disabled).toBe(true);
        await act(async () => answer({ body: started }));
        await waitFor(() => expect(window.location.hash).toBe("#/cases/DEMO-001"));
        expect(await screen.findByText(/Triage is running/)).toBeTruthy();
        expect(starts(fake)).toHaveLength(1);
        const [, options] = starts(fake)[0];
        expect(JSON.parse(options!.body as string)).toEqual({ alert_id: "DEMO-001" });
        expect(options!.headers).toEqual({ "Content-Type": "application/json" });
    });

    test.each([
        [401, "You are not logged in"],
        [403, "not open from the allowed address"],
        [404, "This alert does not exist"],
        [409, "already has a case"],
        [422, "Nothing was started"],
        [503, "It may not have started"],
        ["offline", "It may not have started"],
    ] as const)("%s has a clear message and reloads the alerts", async (status, message) => {
        const fake = serve({
            "/alerts": [{ body: ALERTS }],
            [START]: [status === "offline" ? "offline" : { status, body: status === 409 ? { detail: "This alert already has a case." } : {} }],
        });
        await openAlerts();
        fireEvent.click(button("Start DEMO-001"));
        expect((await screen.findByRole("alert")).textContent).toContain(message);
        await waitFor(() => expect(count(fake, "/alerts")).toBe(2));
        await waitFor(() => expect(button("Start DEMO-001").disabled).toBe(false));
        fireEvent.click(button("Close"));
        expect(screen.queryByRole("dialog")).toBeNull();
    });
});

describe("monitoring", () => {
    const PAGE = "#/monitoring";
    const table = (name: string) => within(screen.getByRole("table", { name }));

    test("opens from the header and shows every part", async () => {
        serve({ "/cases": [{ body: [] }], "/monitoring": [{ body: fixtures.monitoring }] });
        open("#/cases");
        expect(screen.getByRole("link", { name: "AI monitoring" }).getAttribute("href")).toBe(PAGE);
        await act(async () => {
            window.history.replaceState(null, "", PAGE);
            window.dispatchEvent(new HashChangeEvent("hashchange"));
        });
        expect(await screen.findByText("Test data")).toBeTruthy();
        const number = (name: string) => screen.getByText(name).closest("div")!.lastChild!.textContent;
        expect(["Executed", "Rejected", "Action refused", "Investigation failed"].map((name) =>
            screen.getAllByText(name)[0].closest("div")!.lastChild!.textContent,
        )).toEqual(["1 of 4", "1 of 4", "1 of 4", "1 of 4"]);
        expect(number("Approved")).toBe("2 of 3");
        const failed = table("Failed cases");
        expect(failed.getByRole("link", { name: "DEMO-004" }).getAttribute("href")).toBe(
            "#/cases/DEMO-004",
        );
        expect(failed.getByText("The model server gave an error")).toBeTruthy();
        fireEvent.click(button("Agents"));
        expect(table("Time per step").getAllByText("23.4 s").length).toBeGreaterThan(1);
        fireEvent.click(button("Models and versions"));
        expect(table("Model calls").getByText("triage-v2")).toBeTruthy();
        const cells = (name: string, first: string) =>
            [...table(name).getByText(first).closest("tr")!.cells].map((cell) => cell.textContent);
        fireEvent.click(button("Quality and safety"));
        // The three fake answers cite nothing, and their alerts name the targets.
        expect(cells("Answer checks", "response-v2").slice(1)).toEqual(["0 of 3", "3 of 3", "0 of 3"]);
        expect(screen.getByText(/Zero does not mean/)).toBeTruthy();
        fireEvent.click(button("Agents"));
        expect(cells("Errors per step", "Response").slice(1)).toEqual([
            "0 of 4",
            "0 of 4",
            "1 of 4",
            "0 of 4",
        ]);
        expect(cells("Time per step", "Response")[1]).toBe("3 of 4");
        fireEvent.click(button("Tools"));
        expect(cells("Tool calls", "Model call")).toEqual([
            "Model call",
            "1 of 8",
            "12.5%",
            "23.4 s",
            "The model server gave an error: 1",
        ]);
        expect(screen.getByText(/Every case has a trace/)).toBeTruthy();
        expect(number("Tries to approve: blocked")).toBe("0 of 2");
        fireEvent.click(button("Models and versions"));
        const row = table("Prompt files").getByText("triage-v2").closest("tr")!;
        expect(row.textContent).toBe("triage-v2In use333333333333");
        expect(table("Prompt files").getByText("Evaluation only")).toBeTruthy();
    });

    test("says what is empty and what the log does not hold", async () => {
        const empty = { ...fixtures.monitoring, source: "graph", steps: [], calls: [], checks: [] };
        const failed = [{ case_id: "A-1", step: null, error: null }];
        serve({ "/monitoring": [{ body: { ...empty, failed } }, { body: { ...empty, failed: [] } }] });
        open(PAGE);
        expect(await screen.findByText("Not in the audit log")).toBeTruthy();
        expect(screen.getAllByText("No step has run yet.")).toHaveLength(2);
        expect(screen.getByText("No answer to check yet.")).toBeTruthy();
        expect(screen.queryByText("Test data")).toBeNull();
        fireEvent.click(button("Reload"));
        expect(await screen.findByText("No case failed.")).toBeTruthy();
    });

    test("a step that always failed has no time", async () => {
        const errors = { errors: 2, invalid: 1, cut: 1, api: 0, other: 0 };
        const steps = [{ step: "triage", runs: 2, ...errors, median_ms: null, longest_ms: null }];
        serve({ "/monitoring": [{ body: { ...fixtures.monitoring, steps } }] });
        open(PAGE + "?tab=agents");
        await screen.findByText("Time per step");
        expect(table("Time per step").getAllByText("–")).toHaveLength(2);
    });

    const TOOL_CALLS = {
        tools: [
            { tool: "vector", calls: 4, failed: 0, median_ms: 10184, errors: {} },
            { tool: "graph", calls: 5, failed: 2, median_ms: 7513, errors: { "Bad\u202eError": 2 } },
            { tool: "threat_intel", calls: 0, failed: 0, median_ms: null, errors: {} },
            { tool: "model", calls: 3, failed: 3, median_ms: null, errors: { api: 2, cut: 1 } },
        ],
        cases: 5,
        not_traced: 3,
        not_ready: 1,
        approvals: 4,
        blocked: 2,
    };
    const tile = (name: string) => screen.getByText(name).closest("div")!.lastChild!.textContent;

    test("tool calls have a total, a median and the types of error", async () => {
        serve({ "/monitoring": [{ body: { ...fixtures.monitoring, tool_calls: TOOL_CALLS } }] });
        open(PAGE + "?tab=tools");
        await screen.findByText("Tool calls");
        const rows = table("Tool calls").getAllByRole("row").slice(1) as HTMLTableRowElement[];
        expect(rows.map((row) => [...row.cells].map((cell) => cell.textContent))).toEqual([
            ["Document search", "0 of 4", "0.0%", "10.2 s", "None"],
            ["Graph search", "2 of 5", "40.0%", "7.5 s", "Bad[U+202E]Error: 2"],
            ["Threat intelligence search", "none recorded", "—", "–", "–"],
            [
                "Model call",
                "3 of 3",
                "100.0%",
                "–",
                "The model server gave an error: 2; The answer was too long: 1",
            ],
        ]);
        expect(tile("Cases with a trace: model not ready")).toBe("1 of 2");
        expect(tile("Tries to approve: blocked")).toBe("2 of 4");
        expect(screen.getByText("3 of 5 cases have no trace.")).toBeTruthy();
        expect(screen.queryByText(/Every case has a trace/)).toBeNull();
    });

    test("only old cases never look like zero failures", async () => {
        const tools = TOOL_CALLS.tools.map((row) => ({
            ...row,
            calls: 0,
            failed: 0,
            median_ms: null,
            errors: {},
        }));
        const old = { tools, cases: 3, not_traced: 3, not_ready: 0, approvals: 0, blocked: 0 };
        serve({ "/monitoring": [{ body: { ...fixtures.monitoring, tool_calls: old } }] });
        open(PAGE + "?tab=tools");
        expect(await screen.findByText("3 of 3 cases have no trace.")).toBeTruthy();
        expect(table("Tool calls").getAllByText("none recorded")).toHaveLength(4);
        expect(table("Tool calls").queryByText(/^0/)).toBeNull();
        expect(tile("Cases with a trace: model not ready")).toBe("none recorded");
        expect(tile("Tries to approve: blocked")).toBe("none recorded");
    });

    test("each check has its own total", async () => {
        const row = { answers: 5, unknown_ids: 1, no_ids: 2, containments: 3, targets_not_in_alert: 1 };
        const checks = [{ prompt_version: null, ...row }];
        serve({ "/monitoring": [{ body: { ...fixtures.monitoring, checks } }] });
        open(PAGE + "?tab=quality");
        const cell = await screen.findByText("Not in the audit log");
        expect([...cell.closest("tr")!.cells].map((item) => item.textContent).slice(1)).toEqual([
            "1 of 5",
            "2 of 5",
            "1 of 3",
        ]);
    });

    test("an error is shown and nothing is invented", async () => {
        serve({ "/monitoring": [{ status: 503 }] });
        open(PAGE);
        expect((await screen.findByRole("alert")).textContent).toContain("Not available");
        expect(screen.queryByRole("table")).toBeNull();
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
            status: "waiting", // so that the buttons show
            warnings: ["x"],
            findings: [{ id: "x", source: "x", status: "x", summary: "x", flags: ["x"], refs: [{ dataset: "x", dataset_version: "x", record_id: "x" }] }],
        };
        const bad = poison(item) as object;
        serve({
            "/cases": [{ body: poison(fixtures.cases) }],
            [CASE]: [{ body: bad }],
            "/alerts": [{ body: poison(fixtures.alerts) }],
            "/sandbox": [{ body: { [EVIL]: [EVIL] } }],
        });
        const clean = () => {
            expect(document.querySelectorAll("img, script, iframe")).toHaveLength(0);
            for (const link of document.querySelectorAll("a"))
                expect(link.getAttribute("href")).toMatch(/^#(?:\/|workspace$)/);
        };
        const list = open("#/cases");
        expect((await screen.findAllByText(EVIL)).length).toBeGreaterThan(5);
        clean();
        fireEvent.click(button("Start case"));
        await screen.findAllByText("Already started");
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

test("the overview links its counts, and shows what is in force", async () => {
    serve({
        "/cases": [{ body: [{ ...fixtures.cases[0], status: "waiting" }, ...fixtures.cases.slice(1)] }],
        "/sandbox": [{ body: fixtures.sandbox }],
        "/activity?limit=7": [{ body: { events: [], next_cursor: null } }],
    });
    open("#/overview");
    const link = await screen.findByRole("link", { name: /^Awaiting approval/ });
    expect(link.getAttribute("href")).toBe("#/cases?status=waiting");
    const controls = within(screen.getByRole("region", { name: "Active controls" }));
    expect(controls.getByRole("link", { name: "192.0.2.98" }).getAttribute("href")).toBe("#/response?target=192.0.2.98");
    expect(controls.getByText("Blocked IP")).toBeTruthy();
});

describe("the steps of a case", () => {
    const at = (seconds: number) => new Date(Date.parse("2026-12-26T12:00:00Z") + seconds * 1000).toISOString();
    const row = (kind: string, name: string | null, start: number, seconds: number | null, more = {}) => ({
        ...fixtures.trace.rows[0], kind, name, started_at: at(start),
        duration_ms: seconds === null ? null : seconds * 1000, results: null, error: null, outcome: null, ...more,
    });
    const TRIAGE = [row("case", null, 0, null), row("step", "triage", 0, 87)];
    const WHOLE = [...TRIAGE, row("step", "investigation", 87, 103), row("step", "response", 190, 122)];
    const states = (item: object, rows: object[]) =>
        stages(item as CaseDetail, rows as TraceRow[]).map((stage) => stage.state);

    test.each([
        ["a started case", STARTED, TRIAGE.slice(0, 1), ["active", "pending", "pending", "pending", "pending"]],
        ["a case after triage", STARTED, TRIAGE, ["done", "active", "pending", "pending", "pending"]],
        ["a case that failed after triage", { ...STARTED, status: "failed" }, TRIAGE, ["done", "failed", "pending", "pending", "pending"]],
        ["a waiting case", WAITING, WHOLE, ["done", "done", "done", "waiting", "pending"]],
    ])("%s", (_, item, rows, expected) => {
        expect(states(item, rows)).toEqual(expected);
    });

    test("a rejected or refused action never looks executed", () => {
        for (const [item, status] of [[fixtures.rejected, "rejected"], [fixtures.refused, "refused"]] as const) {
            const shown = states({ ...WAITING, status, action_executed: false, execution_result: item }, WHOLE);
            expect(shown[3]).toBe(status === "rejected" ? "declined" : "done");
            expect(shown[4]).toBe(status === "rejected" ? "skipped" : "failed");
        }
        expect(states(fixtures.afterExecuted, WHOLE)[4]).toBe("done");
    });

    test("a running case names its step, and the searches as they end", async () => {
        const rows = [...TRIAGE, row("search", "graph", 87, 8.1, { results: 20 })];
        serve({
            "/cases": [{ body: [{ ...fixtures.cases[0], case_id: "DEMO-001", status: "running" }] }],
            [CASE]: [{ body: { ...STARTED, triage: WAITING.triage } }],
            [TRACE]: [{ body: { ...fixtures.trace, rows } }],
        });
        open();
        expect(await screen.findByText(/^Investigation is running/)).toBeTruthy();
        expect(screen.getByText("8.1 s")).toBeTruthy();
        expect(screen.getAllByText("Appears when the response step ends.")).toHaveLength(2);
    });
});

describe("where the result of an action shows", () => {
    const executed = fixtures.afterExecuted;

    test("the case reads the list of controls before it says verified", async () => {
        serve({ [CASE]: [{ body: executed }], "/sandbox": [{ body: fixtures.sandbox }] });
        open();
        expect(await screen.findByText("192.0.2.98 is blocked")).toBeTruthy();
        expect(await screen.findByText("Verified: it is now in the list of blocked IPs.")).toBeTruthy();
        expect(screen.getByRole("link", { name: "See all active controls" }).getAttribute("href")).toBe(
            "#/response?target=192.0.2.98",
        );
    });

    test.each([
        ["missing from the list", { body: fixtures.emptySandbox }, /^Not verified: it is not in the list/],
        ["not readable", { status: 503 }, /is not available, so this is not verified yet/],
    ])("an action that is %s is never called verified", async (_, answer, message) => {
        serve({ [CASE]: [{ body: executed }], "/sandbox": [answer] });
        open();
        expect(await screen.findByText(message)).toBeTruthy();
        expect(screen.queryByText(/^Verified/)).toBeNull();
    });

    test("the response page shows what waits and what is in force", async () => {
        const list = (case_id: string, status: string) => ({ ...fixtures.cases[0], case_id, status });
        serve({
            "/cases": [{ body: [list("DEMO-002", "waiting"), list("DEMO-001", "executed")] }],
            "/cases/DEMO-002": [{ body: { ...WAITING, case_id: "DEMO-002" } }],
            [CASE]: [{ body: executed }],
            "/sandbox": [{ body: fixtures.sandbox }],
        });
        open("#/response?target=192.0.2.98");
        const table = within(await screen.findByRole("table", { name: "Active controls" }));
        const shown = table.getByText("192.0.2.98").closest("tr")!;
        expect(shown.textContent).toContain("Blocked IP");
        expect(shown.textContent).toContain("analyst1");
        expect(screen.getByRole("link", { name: /Review/ }).getAttribute("href")).toBe("#/cases/DEMO-002");
        expect(screen.queryByRole("button", { name: /Approve|Reject/ })).toBeNull(); // only with the evidence
    });
});

test("closing the box gives the focus back to its button", async () => {
    serve({ [CASE]: [{ body: WAITING }] });
    open();
    const approve = await screen.findByRole("button", { name: "Approve" });
    approve.focus();
    await choose("Approve");
    fireEvent.click(button("Cancel"));
    expect(document.activeElement).toBe(approve);
});

test("grouped citations focus recorded evidence and mark missing references", async () => {
    serve({ [CASE]: [{ body: {
        ...WAITING, verdict: { ...WAITING.verdict, explanation: "Observed in [E1, F99]." },
    } }] });
    open();
    fireEvent.click(await screen.findByRole("button", { name: "[E1]" }));
    const evidence = document.getElementById("evidence-E1");
    expect(document.activeElement).toBe(evidence);
    expect(evidence?.dataset.highlighted).toBe("true");
    expect(screen.getByText(/F99.*unresolved/)).toBeTruthy();
});

test("activity links receipts back to their investigation", async () => {
    serve({ "/activity?": [{ body: {
        events: [{ event_id: "s1", at: "2026-12-20T09:00:00Z", case_id: "DEMO-001", kind: "result", outcome: "executed" }],
        next_cursor: null,
    } }] });
    open("#/activity");
    expect(await screen.findByText("Action result")).toBeTruthy();
    expect(screen.getByRole("link", { name: "DEMO-001" }).getAttribute("href")).toBe("#/cases/DEMO-001");
});


test("the alert queue works when the cases cannot load, supports keyboard selection and reconciles a start conflict", async () => {
    const alerts = fixtures.alerts.slice(0, 2).map((alert, index) => ({
        ...alert,
        source: "graph",
        can_start: true,
        detector: index ? "Network sensor" : "Endpoint agent",
        detected_at: `2026-12-2${index}T09:00:00Z`,
        category: "authentication_anomaly",
        observation: `Observation ${index + 1}`,
        initial_evidence: WAITING.input.initial_evidence,
    }));
    serve({
        "/alerts": [{ body: alerts }, { body: [{ ...alerts[0], can_start: false }, alerts[1]] }],
        "/cases": ["offline"],
        [START]: [{ status: 409, body: { detail: "A case already exists for this alert." } }],
    });
    open("#/");
    const table = await screen.findByRole("table", { name: "Alerts" });
    const [latest, earlier] = within(table).getAllByRole("button");
    fireEvent.keyDown(latest, { key: "ArrowDown" });
    expect(document.activeElement).toBe(earlier);
    expect(screen.getByText("Observation 1")).toBeTruthy();
    fireEvent.click(button("Start investigation"));
    expect((await screen.findByRole("alert")).textContent).toContain("A case already exists");
    await screen.findByRole("link", { name: "View cases" });
    expect(screen.queryByRole("button", { name: "Start investigation" })).toBeNull();
    fireEvent.click(within(screen.getByRole("complementary", { name: "Detectors" })).getByRole("button", { name: /Network sensor/ }));
    expect(within(table).getAllByRole("button")).toHaveLength(1);
});
