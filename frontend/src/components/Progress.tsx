import { Check, Minus, X } from "lucide-react";

import type { CaseDetail, Monitoring, TraceRow } from "../api";
import { elapsed, time } from "../text";
import { useNow } from "../useNow";

type State = "done" | "active" | "waiting" | "failed" | "declined" | "skipped" | "pending";
interface Stage {
    key: string;
    name: string;
    state: State;
    note: string;
}

const WORK: Record<string, string> = {
    triage: "Reading the alert and setting its priority",
    investigation: "Searching the knowledge graph, company documents and threat intelligence",
    response: "Weighing the evidence and choosing one action",
};
const SEARCHES = [
    ["graph", "Knowledge graph"],
    ["vector", "Documents"],
    ["threat_intel", "Threat intelligence"],
];
const STATES: Record<State, string> = {
    done: "done",
    active: "in progress",
    waiting: "waiting for you",
    failed: "failed",
    declined: "rejected",
    skipped: "not carried out",
    pending: "not started",
};

/** The five steps of the workflow, from what the case and its trace have recorded. */
export function stages(item: CaseDetail, rows: TraceRow[]): Stage[] {
    let reached = true; // false after the first step that is not done
    const machine = [
        { key: "triage", name: "Triage", saved: item.triage !== null },
        { key: "investigation", name: "Investigation", saved: item.findings.length > 0 },
        { key: "response", name: "Response", saved: item.verdict !== null },
    ].map(({ key, name, saved }): Stage => {
        const row = rows.filter((entry) => entry.kind === "step" && entry.name === key).at(-1);
        const done = saved || (row !== undefined && row.error === null);
        let state: State = done ? "done" : "pending";
        if (!done && reached) {
            reached = false;
            if (item.status === "running") state = "active";
            if (item.status === "failed") state = "failed";
        }
        return { key, name, state, note: done && row?.duration_ms != null ? time(row.duration_ms) : "" };
    });

    const executed = item.action_executed || item.execution_result?.status === "executed";
    const decided = item.decided !== null || ["executed", "rejected", "refused"].includes(item.status);
    const approval: Stage = { key: "approval", name: "Approval", state: "pending", note: "" };
    if (decided || executed) {
        const choice = item.decided?.decision ?? (item.status === "rejected" ? "reject" : "approve");
        approval.state = choice === "reject" ? "declined" : "done";
        approval.note = choice === "reject" ? "Rejected" : "Approved";
    } else if (item.status === "waiting") approval.state = "waiting";

    const execution: Stage = { key: "execution", name: "Execution", state: "pending", note: "" };
    if (executed) Object.assign(execution, { state: "done", note: "Completed" });
    else if (item.status === "rejected") Object.assign(execution, { state: "skipped", note: "Not carried out" });
    else if (item.status === "refused") Object.assign(execution, { state: "failed", note: "Refused" });
    else if (item.status === "failed" && decided) execution.state = "failed";
    return [...machine, approval, execution];
}

/** When the newest recorded thing ended, so when the current step began. */
function since(rows: TraceRow[], kinds: string[]): number | null {
    const ends = rows
        .filter((row) => kinds.includes(row.kind))
        .map((row) => Date.parse(row.started_at) + (row.kind === "step" ? row.duration_ms ?? 0 : 0));
    return ends.length ? Math.max(...ends) : null;
}

export function Progress({ item, rows, steps, ahead }: {
    item: CaseDetail;
    rows: TraceRow[];
    steps?: Monitoring["steps"];
    ahead: number;
}) {
    const list = stages(item, rows);
    const current = list.find(({ state }) => state === "active" || state === "waiting");
    const now = useNow(current !== undefined);
    const start = current && since(rows, current.state === "waiting" ? ["waiting"] : ["started", "step"]);
    const clock = start ? elapsed(now - start) : "";
    const queued = current?.key === "triage" && ahead > 0;
    const usual = steps?.find((step) => step.step === current?.key)?.median_ms;
    const searched = new Map(rows.filter((row) => row.kind === "search").map((row) => [row.name, row]));
    return (
        <section className="progress" aria-label="Case progress">
            <ol>
                {list.map((stage) => (
                    <li key={stage.key} className={`stage ${queued && stage === current ? "pending" : stage.state}`}>
                        <span className="stage-mark" aria-hidden="true">
                            {stage.state === "done" && <Check size={13} strokeWidth={3} />}
                            {["failed", "declined"].includes(stage.state) && <X size={13} strokeWidth={3} />}
                            {stage.state === "skipped" && <Minus size={13} strokeWidth={3} />}
                        </span>
                        <strong>{stage.name}</strong>
                        <span className="visually-hidden">{STATES[stage.state]}</span>
                        <span className="stage-note">
                            {stage === current ? (queued ? "Queued" : clock) : stage.note}
                        </span>
                    </li>
                ))}
            </ol>
            {current?.state === "active" && (
                <div className="progress-now">
                    <p>
                        {queued
                            ? `Queued. ${ahead} earlier ${ahead === 1 ? "investigation is" : "investigations are"} running first.`
                            : `${current.name} is running. ${WORK[current.key]}.`}
                        {!queued && usual != null && <span className="quiet"> Usually {time(usual)}.</span>}
                    </p>
                    {current.key === "investigation" && (
                        <ul className="searches">
                            {SEARCHES.map(([key, label]) => {
                                const row = searched.get(key);
                                return (
                                    <li key={key} className={row ? (row.error ? "failed" : "done") : ""}>
                                        {label}
                                        {row && <span>{row.error ? "failed" : time(row.duration_ms)}</span>}
                                    </li>
                                );
                            })}
                        </ul>
                    )}
                </div>
            )}
        </section>
    );
}
