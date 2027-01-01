import { Fragment, type ReactNode, useCallback, useEffect, useRef, useState } from "react";

import type { CaseDetail as Case, Choice } from "../api";
import { decide, decisionError, getCase, getControls, getMonitoring, getTrace, loadError } from "../api";
import { useCases } from "../cases";
import { ActionIcon } from "../components/ActionIcon";
import { NotSearchedLabel, Severity, Status, TestLabel } from "../components/Badge";
import { Decision } from "../components/Decision";
import { Loading } from "../components/Loading";
import { Outcome } from "../components/Outcome";
import { Progress } from "../components/Progress";
import { Trace } from "../components/Trace";
import { backToCases, pageParams, setPageParams } from "../navigation";
import { actionLabel, exact, utc, words } from "../text";
import { useLoad } from "../useLoad";
import { GraphSearch } from "./GraphSearch";

interface Notice {
    kind: "good" | "neutral" | "warning" | "error";
    text: string;
}

const AGAIN = "This case is closed. To try again, start the alert again.";

const RESULTS: Record<string, (detail: string) => Notice> = {
    executed: (detail) => ({ kind: "good", text: `Executed: ${detail}` }),
    rejected: () => ({ kind: "neutral", text: "Rejected. Nothing was executed." }),
    refused: (detail) => ({ kind: "warning", text: `Refused, nothing was changed: ${detail}. ${AGAIN}` }),
};

const HELPERS: Record<string, string> = {
    rag: "Company documents",
    kg: "Knowledge graph",
    threat_intel: "Threat intelligence",
};

const TABS = [["evidence", "Evidence"], ["relationships", "Relationships"], ["trace", "Trace"]];

export function CaseDetail({ caseId }: { caseId: string }) {
    const load = useCallback(() => getCase(caseId), [caseId]);
    const { data, error, reload, updated } = useLoad(load, (item) => item.status === "running");
    const controls = useLoad(getControls);
    const monitoring = useLoad(getMonitoring);
    const cases = useCases();
    const traceLoad = useCallback(() => getTrace(caseId), [caseId]);
    const trace = useLoad(traceLoad, () => data?.status === "running");
    const previousStatus = useRef<string | undefined>(undefined);
    useEffect(() => {
        if (previousStatus.current === "running" && data?.status !== "running") {
            void trace.reload();
            void cases.reload();
        }
        previousStatus.current = data?.status;
    }, [data?.status, trace.reload, cases.reload]);
    const [notice, setNotice] = useState<Notice | null>(null);

    /** Always reloads, because the result or the proposed action may have changed. */
    async function send(item: Case, choice: Choice, comment: string) {
        if (!item.proposed_action) return;
        setNotice(null);
        try {
            const result = await decide(item.case_id, item.proposed_action, choice, comment);
            const show = Object.hasOwn(RESULTS, result.status) ? RESULTS[result.status] : null;
            setNotice(
                show?.(result.detail) ?? {
                    kind: "neutral",
                    text: `${result.status}: ${result.detail}`,
                },
            );
        } catch (failure) {
            setNotice({ kind: "error", text: decisionError(failure) });
        }
        // The lists first: the result must never appear next to an older list.
        await controls.reload();
        await Promise.all([reload(), trace.reload()]);
        void cases.reload();
    }

    // The API lists the newest case first, and works on one case at a time.
    const position = cases.data?.findIndex((item) => item.case_id === caseId) ?? -1;
    const ahead = position < 0 ? 0 :
        cases.data!.slice(position + 1).filter((item) => item.status === "running").length;
    const rows = trace.data?.rows ?? [];
    const live = useRef(false); // true once this page has seen the case run or change
    if (data?.status === "running" || notice) live.current = true;

    return (
        <>
            <p className="breadcrumb">
                <a href={backToCases()}>All cases</a> <span aria-hidden="true">/</span> <code>{caseId}</code>
            </p>
            {error !== undefined && (
                <p className="notice error" role="alert">
                    {loadError(error)} {updated !== undefined && `Last updated ${utc(new Date(updated).toISOString(), true)}.`}
                </p>
            )}
            {!data && error === undefined && <Loading label="Loading the case…" />}
            {data && <div className={live.current ? "live" : undefined}>
                <Heading item={data} />
                <Progress item={data} rows={rows} steps={monitoring.data?.steps} ahead={ahead} />
                <Messages item={data} />
                <Record item={data}
                    trace={<Trace data={trace.data} error={trace.error} />}>
                    {notice && (
                        <p role="status"
                            className={`notice ${notice.kind} ${data.execution_result ? "visually-hidden" : ""}`}>
                            {notice.text}
                        </p>
                    )}
                    {/* A failed refresh may leave an old proposal on screen. */}
                    {data.status === "waiting" && data.proposed_action && error === undefined && (
                        <Decision
                            caseId={data.case_id}
                            proposed={data.proposed_action}
                            warnings={data.warnings}
                            send={(choice, comment) => send(data, choice, comment)}
                        />
                    )}
                    <Outcome item={data} controls={controls.error === undefined ? controls.data : undefined}
                        checking={controls.error === undefined} fresh={notice !== null} />
                </Record>
            </div>}
        </>
    );
}

function Heading({ item }: { item: Case }) {
    const alert = item.input?.alert;
    return (
        <header className="case-heading">
            <div className="heading">
                <h1>{alert?.title ?? "This case cannot be read"}</h1>
                <Status value={item.status} />
                <NotSearchedLabel show={item.not_searched} />
                <TestLabel source={item.source} />
            </div>
            {alert && (
                <dl className="case-meta">
                    <div><dt>Severity</dt><dd><Severity value={alert.initial_severity} /></dd></div>
                    <div><dt>Host</dt><dd><code>{exact(alert.host)}</code></dd></div>
                    <div><dt>Category</dt><dd>{words(alert.category)}</dd></div>
                    <div><dt>Detector</dt><dd>{words(alert.source)}</dd></div>
                    <div><dt>Detected</dt><dd><time dateTime={alert.detected_at}>{utc(alert.detected_at)}</time></dd></div>
                </dl>
            )}
        </header>
    );
}

/** Everything that the analyst must know about the case itself, before its content. */
function Messages({ item }: { item: Case }) {
    const result = item.execution_result;
    const lostResult = item.status === "failed" && item.action_executed && !result;
    return (
        <>
            {item.damaged && (
                <p className="notice error">
                    The saved data of this case is damaged, or does not fit this version of the
                    program. Nothing was deleted. The reason is in the log of the server.
                </p>
            )}
            {lostResult && (
                <p className="notice error">
                    The action of this case was executed, but its details cannot be read. The alert
                    cannot be started again.
                </p>
            )}
            {item.status === "failed" && !item.damaged && !lostResult && (
                <p className="notice error">
                    {result?.status === "executed"
                        ? "This case failed after its action ran. See the result below. " +
                          "The alert cannot be started again."
                        : `This case failed. The reason is in the log of the server. ${AGAIN}`}
                </p>
            )}
            {item.not_searched && (
                <p className="notice warning">
                    <strong>Nothing was searched.</strong> The investigation agent is not connected
                    yet: no document, no knowledge graph and no threat intelligence. The verdict
                    uses only the alert and its initial evidence.
                </p>
            )}
        </>
    );
}

function Record({ item, children, trace }: { item: Case; children: ReactNode; trace: ReactNode }) {
    const [tab, setTab] = useState(() => {
        const asked = pageParams().get("tab");
        return TABS.some(([value]) => value === asked) ? asked : "evidence";
    });
    const [citation, setCitation] = useState<{ id: string } | null>(null);
    useEffect(() => {
        if (!citation || tab !== "evidence") return;
        const record = document.getElementById(`evidence-${citation.id}`);
        record?.focus({ preventScroll: true });
        record?.scrollIntoView?.({ block: "center" });
    }, [citation, tab]);

    function show(value: string) {
        setTab(value);
        setPageParams({ tab: value === "evidence" ? "" : value });
    }
    function inspect(id: string) {
        setCitation({ id });
        if (tab !== "evidence") show("evidence");
    }
    const proposed = item.proposed_action;
    const entities = [item.input?.alert.host];
    if (proposed && ["isolate_host", "disable_user"].includes(proposed.action)) entities.push(proposed.target);
    return (
        <div className="case-layout">
            <div className="case-record panel">
                <div className="tabs" aria-label="Case record">
                    {TABS.map(([value, label]) => (
                        <button key={value} aria-pressed={tab === value} onClick={() => show(value)}>{label}</button>
                    ))}
                </div>
                <div className="tab-content" key={tab}>
                    {tab === "trace" ? trace : tab === "relationships" ?
                        <GraphSearch embedded suggestions={[...new Set(entities.filter((name) => name !== undefined))]} /> :
                        <Evidence item={item} highlighted={citation?.id ?? null} />}
                </div>
            </div>
            <div className="case-review panel">
                <Assessment item={item} inspect={inspect} />
                <div className="response" role="group" aria-label="Response">
                    <Proposal item={item} />
                    {children}
                </div>
            </div>
        </div>
    );
}

function Evidence({ item, highlighted }: { item: Case; highlighted: string | null }) {
    return (
        <div className="evidence">
            {item.input && <Alert input={item.input} highlighted={highlighted} />}
            <section aria-labelledby="triage">
                <h2 id="triage">Triage</h2>
                {item.triage ? (
                    <div className="arrives">
                        <p>{item.triage.reasoning}</p>
                        <dl className="inline-facts">
                            <div><dt>Suspicious</dt><dd>{item.triage.suspicious ? "Yes" : "No"}</dd></div>
                            <div><dt>ATT&CK technique</dt><dd>{item.triage.technique ? <code>{item.triage.technique}</code> : "None"}</dd></div>
                            <div><dt>Priority</dt><dd><Severity value={item.triage.priority} /></dd></div>
                        </dl>
                    </div>
                ) : (
                    <Unavailable status={item.status} step="triage" />
                )}
            </section>

            <section aria-labelledby="findings">
                <h2 id="findings">Findings</h2>
                {item.findings.length === 0 && <Unavailable status={item.status} step="the investigation" />}
                {item.findings.map((finding, index) => (
                    <Finding key={index} finding={finding} searched={!item.not_searched}
                        highlighted={highlighted === finding.id} />
                ))}
            </section>
        </div>
    );
}

function Finding({ finding, searched, highlighted }: {
    finding: Case["findings"][number];
    searched: boolean;
    highlighted: boolean;
}) {
    // The graph helper writes one fact on each line.
    const facts = finding.summary.split("\n").filter((line) => line.trim());
    return (
        <article className="evidence-record arrives" id={`evidence-${finding.id}`} tabIndex={-1}
            data-highlighted={highlighted} aria-label={`Evidence ${finding.id}`}>
            <h3>
                <code className="evidence-id">{finding.id}</code>
                {Object.hasOwn(HELPERS, finding.source) ? HELPERS[finding.source] : finding.source}
                {searched && <span className="quiet">{words(finding.status)}</span>}
            </h3>
            {finding.flags.length > 0 && (
                <p className="notice warning">
                    Do not trust this text. It may try to give orders to the model:{" "}
                    {finding.flags.join(", ")}
                </p>
            )}
            {facts.length > 1
                ? <ul className="fact-list">{facts.map((fact, index) => <li key={index}>{fact}</li>)}</ul>
                : <p>{finding.summary}</p>}
            {finding.refs.length > 0 && (
                <details className="refs">
                    <summary>{finding.refs.length} source {finding.refs.length === 1 ? "record" : "records"}</summary>
                    <ul>
                        {finding.refs.map((ref) => (
                            <li key={`${ref.dataset}/${ref.record_id}`}>
                                <code>{ref.record_id}</code>
                                <span className="quiet">{ref.dataset_version} ({ref.dataset})</span>
                            </li>
                        ))}
                    </ul>
                </details>
            )}
        </article>
    );
}

function Assessment({ item, inspect }: { item: Case; inspect: (id: string) => void }) {
    const { verdict } = item;
    return (
        <section className="assessment" aria-labelledby="verdict">
            <h2 id="verdict">AI assessment</h2>
            {verdict ? (
                <div className="arrives">
                    <p className="classification">{words(verdict.classification)}</p>
                    <dl className="inline-facts">
                        <div>
                            <dt>Severity</dt>
                            <dd>{verdict.severity ? <Severity value={verdict.severity} /> : "None"}</dd>
                        </div>
                        <div><dt>Confidence</dt><dd>{words(verdict.confidence)}</dd></div>
                    </dl>
                    <p><Citations text={verdict.explanation} item={item} inspect={inspect} /></p>
                    {verdict.limitations.length > 0 && (
                        <>
                            <h3>What it could not confirm</h3>
                            <ul>
                                {verdict.limitations.map((text, index) => (
                                    <li key={index}>{text}</li>
                                ))}
                            </ul>
                        </>
                    )}
                </div>
            ) : (
                <Unavailable status={item.status} step="the response step" />
            )}
        </section>
    );
}

function Proposal({ item }: { item: Case }) {
    const { proposed_action: proposed, execution_result: result, verdict } = item;
    if (proposed && result) return null; // the result names the action and its target
    return (
        <section aria-labelledby="action">
            <h2 id="action">Proposed action</h2>
            {proposed ? (
                <div className="arrives">
                    <p className="proposal">
                        <ActionIcon action={proposed.action} />
                        <strong>{actionLabel(proposed.action)}</strong>
                        <code className="target">{exact(proposed.target)}</code>
                    </p>
                    {/* The workflow repeats the explanation here. It is shown once. */}
                    {proposed.reason !== verdict?.explanation && <p>{proposed.reason}</p>}
                </div>
            ) : (
                <Unavailable status={item.status} step="the response step" />
            )}
        </section>
    );
}

function Unavailable({ status, step }: { status: string; step: string }) {
    return <p className="quiet">{status === "running" ? `Appears when ${step} ends.` : "Not available."}</p>;
}

function Alert({ input, highlighted }: { input: NonNullable<Case["input"]>; highlighted: string | null }) {
    const { alert, initial_evidence: evidence } = input;
    return (
        <section aria-labelledby="alert">
            <h2 id="alert">Alert</h2>
            <p>{alert.observation}</p>
            {evidence.map((entry, index) => {
                const id = `E${index + 1}`;
                return (
                    <article key={id} id={`evidence-${id}`} tabIndex={-1} className="evidence-record"
                        data-highlighted={highlighted === id} aria-label={`Evidence ${id}`}>
                        <h3>
                            <code className="evidence-id">{id}</code>
                            {words(entry.source)}
                            <time className="quiet" dateTime={entry.observed_at}>{utc(entry.observed_at)}</time>
                        </h3>
                        <p>{entry.observation}</p>
                    </article>
                );
            })}
            <p className="quiet small">Evidence available up to {utc(input.assessment_at)}.</p>
        </section>
    );
}

function citationExists(item: Case, id: string) {
    const index = /^E[1-9][0-9]*$/.test(id) ? Number(id.slice(1)) - 1 : -1;
    return Boolean(item.input?.initial_evidence[index]) || item.findings.some((entry) => entry.id === id);
}

function Citations({ text, item, inspect }: {
    text: string;
    item: Case;
    inspect: (id: string) => void;
}) {
    const group = /\[\s*[EFS][0-9]+(?:\s*,\s*[EFS][0-9]+)*\s*\]/g;
    const parts: ReactNode[] = [];
    let end = 0;
    for (const match of text.matchAll(group)) {
        parts.push(text.slice(end, match.index));
        const ids = match[0].match(/[EFS][0-9]+/g) ?? [];
        parts.push(<Fragment key={match.index}>{ids.map((id, index) =>
            citationExists(item, id)
                ? <button className="citation" key={index} onClick={() => inspect(id)}>[{id}]</button>
                : <span className="unresolved" key={index}>[{id}] (unresolved)</span>,
        )}</Fragment>);
        end = match.index + match[0].length;
    }
    parts.push(text.slice(end));
    return parts;
}
