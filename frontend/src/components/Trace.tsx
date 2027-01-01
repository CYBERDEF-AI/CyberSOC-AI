import type { ReactNode } from "react";

import type { CaseTrace, TraceRow } from "../api";
import { ERRORS, TOOLS, clock, exact, known, time, utc, words } from "../text";

const MISSING = "not recorded";
const KINDS: Record<string, string> = {
    started: "Case started",
    model: "Model call",
    not_ready: "Model not ready",
    interrupted: "Interrupted",
    waiting: "Waiting for a decision",
    blocked: "Approval blocked",
    decision: "Decision",
};
const OUTCOMES: Record<string, string> = {
    approve: "Approved",
    reject: "Rejected",
    executed: "Executed",
    rejected: "Rejected, nothing was executed",
    refused: "Refused, nothing was changed",
    target_not_in_alert: "The alert does not name the target",
    other_action: "The request was for another action or target",
};
const RESULTS: Record<string, string> = {
    not_ready: "The case failed before its first step",
    interrupted: "The server stopped during the case. This is when it was noticed",
};

/** Recorded activity for the current investigation. */
export function Trace({ data, error }: { data?: CaseTrace; error?: unknown }) {
    if (data && data.rows.length > 0) return <Rows data={data} />;
    return (
        <section aria-labelledby="trace">
            <h2 id="trace">Trace</h2>
            <p className="quiet">
                {error !== undefined
                    ? "The trace is not available. The rest of the case is not affected."
                    : data
                      ? "Not recorded."
                      : "Loading the trace…"}
            </p>
        </section>
    );
}

/** The work of the agents only. The time that a person takes would hide it. */
const isWork = (row: TraceRow) =>
    ["step", "model", "search"].includes(row.kind) && !["approval", "execute"].includes(row.name ?? "");

function Rows({ data }: { data: CaseTrace }) {
    const spans = data.rows.filter(isWork).map((row) => {
        const start = Date.parse(row.started_at);
        return { start, end: start + (row.duration_ms ?? 0) };
    });
    const first = Math.min(...spans.map(({ start }) => start));
    const length = Math.max(1, ...spans.map(({ end }) => end - first));
    return (
        <>
            <div className="table trace">
                <table aria-label="Trace">
                    <thead>
                        <tr>
                            <th>Time (UTC)</th>
                            <th>What</th>
                            <th>Duration</th>
                            <th>Result</th>
                            <th>Versions</th>
                        </tr>
                    </thead>
                    <tbody>
                        {data.rows.map((row, index) => (
                            <tr key={index} className={row.error ? "failed" : row.kind === "step" ? "step" : ""}>
                                <td className="time" title={utc(row.started_at, true)}>{clock(row.started_at)}</td>
                                <td>{title(row)}</td>
                                <td className="duration">
                                    {duration(row)}
                                    {isWork(row) && row.duration_ms !== null && (
                                        <span className="span" aria-hidden="true">
                                            <i style={{
                                                left: `${((Date.parse(row.started_at) - first) / length) * 100}%`,
                                                width: `${(row.duration_ms / length) * 100}%`,
                                            }} />
                                        </span>
                                    )}
                                </td>
                                <td>{result(row)}</td>
                                <td className="versions">{versions(row)}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
            <p className="quiet small table-note">
                Recorded on {utc(data.rows[0].started_at).slice(0, 10)}. The bars show when each step of the agents ran.
                {!data.recorded && ` This case is older than the trace. Its searches, model calls, versions and
                    interruptions are ${MISSING}. The steps come from the audit log.`}
            </p>
        </>
    );
}

function title(row: TraceRow): string {
    if (row.kind === "step") return words(row.name ?? "Step");
    if (row.kind === "search") return known(TOOLS, row.name ?? "Search");
    return known(KINDS, row.kind);
}

/** The length of a decision is how long the case waited for it. */
function duration(row: TraceRow): string {
    if (row.kind === "decision")
        return row.duration_ms === null ? `waiting time ${MISSING}` : `waited ${long(row.duration_ms)}`;
    return time(row.duration_ms);
}

function long(ms: number): string {
    if (ms < 120_000) return time(ms);
    const minutes = ms / 60_000;
    return minutes < 120 ? `${minutes.toFixed(1)} min` : `${(minutes / 60).toFixed(1)} h`;
}

function result(row: TraceRow): string {
    if (row.error !== null) return known(ERRORS, exact(row.error));
    if (row.outcome !== null) return known(OUTCOMES, row.outcome);
    if (row.kind === "search" && row.results !== null)
        return `${row.results} ${row.results === 1 ? "result" : "results"}`;
    if (row.kind === "search") return MISSING;
    if (row.kind === "step") return "Done";
    if (row.kind === "model") return "Answered";
    return RESULTS[row.kind] ?? "";
}

function versions({ kind, versions: used }: TraceRow): ReactNode {
    if (kind === "model")
        return (
            <>
                Prompt {text(used.prompt)}, hash {hash(used.prompt_sha256)}
                <br />
                Model {text(used.model)}, digest {hash(used.model_digest)}
            </>
        );
    if (kind === "search")
        return (
            <>
                Corpus {text(used.corpus)}
                <br />
                Index {hash(used.index, 18)}, retriever {text(used.retriever)}
            </>
        );
    if (kind === "started" || kind === "decision")
        return (
            <>
                Commit {hash(used.commit)}
                {used.files_changed === null
                    ? ""
                    : used.files_changed
                      ? ", files changed"
                      : ", no file changed"}
            </>
        );
    return null;
}

const text = (value: string | null) => (value === null ? MISSING : exact(value));

const hash = (value: string | null, length = 12) =>
    value === null ? MISSING : <code title={value}>{exact(value).slice(0, length)}</code>;
