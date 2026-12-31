import { type ReactNode, useCallback } from "react";

import type { CaseTrace, TraceRow } from "../api";
import { getTrace } from "../api";
import { ERRORS, exact, known, time, utc } from "../text";
import { useLoad } from "../useLoad";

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
const SEARCHES: Record<string, string> = {
    vector: "Vector search",
    graph: "Graph search",
    threat_intel: "Threat intelligence search",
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

/** What happened in a case, in order. It loads once: the page mounts it again after a change. */
export function Trace({ caseId }: { caseId: string }) {
    const load = useCallback(() => getTrace(caseId), [caseId]);
    const { data, error } = useLoad(load);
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

function Rows({ data }: { data: CaseTrace }) {
    return (
        <>
            <div className="table">
                <table>
                    <caption>Trace</caption>
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>What</th>
                            <th className="number">Duration</th>
                            <th>Result</th>
                            <th>Versions</th>
                        </tr>
                    </thead>
                    <tbody>
                        {data.rows.map((row, index) => (
                            <tr key={index}>
                                <td className="time">{utc(row.started_at, true)}</td>
                                <td>{title(row)}</td>
                                <td className="number">{duration(row)}</td>
                                <td>{result(row)}</td>
                                <td>{versions(row)}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
            {!data.recorded && (
                <p className="quiet">
                    This case is older than the trace. Its searches, model calls, versions and
                    interruptions are {MISSING}. The steps come from the audit log.
                </p>
            )}
        </>
    );
}

function title(row: TraceRow): string {
    if (row.kind === "step") return `Step: ${row.name}`;
    if (row.kind === "search") return known(SEARCHES, row.name ?? "Search");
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
