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
    const all: Record<string, Answer[]> = {
        "/sandbox": [{ body: fixtures.emptySandbox }],
        [TRACE]: [{ body: { ...fixtures.trace, rows: [] } }],
        ...routes,
    };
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
const TRACE = `${CASE}/trace`;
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
        expect(screen.getAllByText("FAKE DATA")).toHaveLength(4);
        expect(screen.getAllByText("High")).toHaveLength(4);
        expect(screen.getAllByText("2026-12-20 09:00 UTC")).toHaveLength(4);
        expect(screen.queryByText("NOT SEARCHED")).toBeNull();
        expect(await screen.findByText("192.0.2.98")).toBeTruthy();
        expect(buttons().map((item) => item.textContent)).toEqual(["Start case"]);
    });

    test("does not call real data fake", async () => {
        serve({ "/cases": [{ body: [{ ...fixtures.cases[0], case_id: "DEMO-001", source: "graph" }] }] });
        open("");
        await screen.findByRole("link", { name: "DEMO-001" });
        expect(screen.queryByText("FAKE DATA")).toBeNull();
    });

    test("says when there is no case", async () => {
        serve({ "/cases": [{ body: [] }] });
        open("");
        expect(await screen.findByText(/There is no case yet/)).toBeTruthy();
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

describe("knowledge graph", () => {
    const address = (name: string) => `/graph?name=${encodeURIComponent(name)}`;
    const search = (name: string) => {
        fireEvent.change(screen.getByLabelText("Host or user"), { target: { value: name } });
        fireEvent.click(button("Search"));
    };

    test("opens from the header and shows the connections", async () => {
        serve({ "/cases": [{ body: [] }], [address("ws-01")]: [{ body: fixtures.graph }] });
        open("");
        const link = screen.getByRole("link", { name: "Knowledge graph" });
        expect(link.getAttribute("href")).toBe("#/graph");
        await act(async () => {
            window.location.hash = "#/graph";
            window.dispatchEvent(new HashChangeEvent("hashchange"));
        });
        search(" ws-01 ");
        expect(await screen.findByRole("heading", { name: /ws-01\.astervale\.example/ })).toBeTruthy();
        expect(screen.getAllByRole("row")).toHaveLength(fixtures.graph.rows.length + 1);
        expect(screen.getByText("nadia.benali")).toBeTruthy();
        expect(screen.getByText("2026-07-01 00:00 UTC")).toBeTruthy();
        expect(screen.getByText("FAKE DATA")).toBeTruthy();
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
        expect(screen.queryByText("FAKE DATA")).toBeNull();
    });

    test("says when nothing is found, and sends no empty search", async () => {
        const fake = serve({ [address("ws-99")]: [{ body: fixtures.graphNothing }] });
        open("#/graph");
        search("  ");
        expect(fake).not.toHaveBeenCalled();
        search("ws-99");
        expect(await screen.findByText("No host or user has this name.")).toBeTruthy();
    });

    test.each([
        [503, /Start Neo4j, then search again/],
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
        expect(await screen.findByText("nadia.benali")).toBeTruthy();
        expect(screen.queryByRole("alert")).toBeNull();
    });

    test("a slow old answer does not replace a newer one", async () => {
        let finish = (_: { body: unknown }) => {};
        const slow = new Promise<{ body: unknown }>((resolve) => (finish = resolve));
        serve({ [address("old")]: [slow], [address("new")]: [{ body: fixtures.graph }] });
        open("#/graph");
        search("old");
        search("new");
        await screen.findByText("nadia.benali");
        await act(async () => finish({ body: fixtures.graphNothing }));
        expect(screen.getByText("nadia.benali")).toBeTruthy();
    });

    test("shows the text of a record as text", async () => {
        const evil = "<img src=x onerror=alert(1)>";
        const row = { relation: evil, kind: evil, name: evil, detail: evil, valid_until: evil };
        const body = { source: "graph", matches: [{ name: evil, kind: "host" }], rows: [row], more: false };
        serve({ [address("x")]: [{ body }] });
        open("#/graph");
        search("x");
        expect((await screen.findAllByText(evil)).length).toBe(5);
        expect(document.querySelectorAll("img")).toHaveLength(0);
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
        const table = await screen.findByRole("table", { name: "Trace" });
        const rows = within(table).getAllByRole("row").slice(1);
        return rows.map((item) => [...item.children].slice(1).map((cell) => cell.textContent));
    }

    test("shows a real trace in the order of the API", async () => {
        const rows = await cells(fixtures.trace);
        expect(rows.map(([what]) => what)).toEqual([
            "Case started",
            "Step: triage",
            "Model call",
            "Step: investigation",
            "Step: response",
            "Model call",
            "Waiting for a decision",
            "Decision",
            "Step: approval",
            "Step: execute",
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
            ["Vector search", "1.5 s", "1 result", missing],
            ["Threat intelligence search", "1.5 s", "100 results", missing],
            ["Vector search", "1.5 s", "ServiceUnavailable", missing],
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
        expect(await screen.findByText(/The trace is not available/)).toBeTruthy();
        expect(button(/Approve/)).toBeTruthy();
    });

    test("loads again after a blocked approval", async () => {
        const fake = serve({
            [CASE]: [{ body: WAITING }],
            [DECISION]: [{ status: 409, body: { detail: "Approve is blocked" } }],
        });
        open();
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
        expect(buttons()).toHaveLength(0);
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
        open("");
        const label = await screen.findByText("ACTION EXECUTED"); // exactly one
        const row = within(label.closest("tr")!);
        expect(row.getByRole("link", { name: "A" })).toBeTruthy();
        expect(row.getByText("Failed")).toBeTruthy();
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
        expect(within(result).getByText("Reject")).toBeTruthy();
        expect(within(result).getByText("<b>sara</b>")).toBeTruthy();
        expect(within(result).getByText(comment)).toBeTruthy();
        expect(result.querySelectorAll("img, b")).toHaveLength(0);
    });

    test("the real record is shown, and a missing one is not hidden", async () => {
        serve({ [CASE]: [{ body: fixtures.afterExecuted }] });
        const page = open();
        expect(await screen.findByText("anas")).toBeTruthy();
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
        expect(buttons()).toHaveLength(0);
    });

    test("a damaged case does not break the list", async () => {
        const lost = { title: null, host: null, detected_at: null, severity: null };
        const damaged = { ...fixtures.cases[0], ...lost, case_id: "BAD-1", status: "failed" };
        serve({ "/cases": [{ body: [damaged, ...fixtures.cases] }] });
        open("");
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
        const list = open("");
        expect(await screen.findByText("NOT SEARCHED")).toBeTruthy();
        list.unmount();
        open();
        expect(await screen.findByText("NOT SEARCHED")).toBeTruthy();
        expect(screen.getByText("Nothing was searched.").parentElement!.textContent).toContain(
            "uses only the alert and its initial evidence",
        );
        expect(screen.getAllByText(/^Not searched: this part/)).toHaveLength(3);
        expect(screen.queryByText("FAKE DATA")).toBeNull();
        expect(button(/Approve/)).toBeTruthy();
    });

    test("a searched case does not say it", async () => {
        serve({ [CASE]: [{ body: { ...WAITING, source: "graph" } }] });
        open();
        await screen.findByRole("heading", { name: "Findings" });
        expect(screen.queryByText("NOT SEARCHED")).toBeNull();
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
        expect(buttons()).toHaveLength(0);
    });
});

describe("start a case", () => {
    const ALERTS = fixtures.alerts.map((item) => ({ ...item, can_start: item.alert_id !== "DEMO-002" }));
    const LIST = { body: [] as unknown[] };

    async function openAlerts() {
        open("");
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
            "/cases": [LIST, slow],
            [CASE]: [{ body: { ...WAITING, status: "running" } }],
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
        expect(await screen.findByText(/The analysis is running/)).toBeTruthy();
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
            "/cases": [LIST, status === "offline" ? "offline" : { status }],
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
        open("");
        expect(screen.getByRole("link", { name: "Monitoring" }).getAttribute("href")).toBe(PAGE);
        await act(async () => {
            window.location.hash = PAGE;
            window.dispatchEvent(new HashChangeEvent("hashchange"));
        });
        expect(await screen.findByText("FAKE DATA")).toBeTruthy();
        const number = (name: string) => screen.getByText(name).closest("div")!.lastChild!.textContent;
        expect(["Executed", "Rejected", "Refused", "Failed"].map((name) =>
            screen.getAllByText(name)[0].closest("div")!.lastChild!.textContent,
        )).toEqual(["1 of 4", "1 of 4", "1 of 4", "1 of 4"]);
        expect(number("Approved")).toBe("2 of 3");
        const failed = table("Failed cases");
        expect(failed.getByRole("link", { name: "DEMO-004" }).getAttribute("href")).toBe(
            "#/cases/DEMO-004",
        );
        expect(failed.getByText("The model server gave an error")).toBeTruthy();
        expect(table("Time per step").getAllByText("23.4 s").length).toBeGreaterThan(1);
        expect(table("Model calls").getByText("triage-v2")).toBeTruthy();
        const cells = (name: string, first: string) =>
            [...table(name).getByText(first).closest("tr")!.cells].map((cell) => cell.textContent);
        // The three fake answers cite nothing, and their alerts name the targets.
        expect(cells("Answer checks", "response-v2").slice(1)).toEqual(["0 of 3", "3 of 3", "0 of 3"]);
        expect(screen.getByText(/Zero does not mean/)).toBeTruthy();
        expect(cells("Errors per step", "Response").slice(1)).toEqual([
            "0 of 4",
            "0 of 4",
            "1 of 4",
            "0 of 4",
        ]);
        expect(cells("Time per step", "Response")[1]).toBe("3 of 4");
        expect(cells("Tool calls", "Model call")).toEqual([
            "Model call",
            "1 of 8",
            "23.4 s",
            "The model server gave an error: 1",
        ]);
        expect(screen.getByText(/Every case has a trace/)).toBeTruthy();
        expect(number("Tries to approve: blocked")).toBe("0 of 2");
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
        expect(screen.queryByText("FAKE DATA")).toBeNull();
        fireEvent.click(button("Reload"));
        expect(await screen.findByText("No case failed.")).toBeTruthy();
    });

    test("a step that always failed has no time", async () => {
        const errors = { errors: 2, invalid: 1, cut: 1, api: 0, other: 0 };
        const steps = [{ step: "triage", runs: 2, ...errors, median_ms: null, longest_ms: null }];
        serve({ "/monitoring": [{ body: { ...fixtures.monitoring, steps } }] });
        open(PAGE);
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
        open(PAGE);
        await screen.findByText("Tool calls");
        const rows = table("Tool calls").getAllByRole("row").slice(1) as HTMLTableRowElement[];
        expect(rows.map((row) => [...row.cells].map((cell) => cell.textContent))).toEqual([
            ["Vector search", "0 of 4", "10.2 s", "None"],
            ["Graph search", "2 of 5", "7.5 s", "Bad[U+202E]Error: 2"],
            ["Threat intelligence search", "none recorded", "–", "–"],
            [
                "Model call",
                "3 of 3",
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
        open(PAGE);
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
        open(PAGE);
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
                expect(link.getAttribute("href")).toMatch(/^#\//);
        };
        const list = open("");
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
