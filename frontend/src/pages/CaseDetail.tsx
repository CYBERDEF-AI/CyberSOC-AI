import { useCallback, useState } from "react";

import type { CaseDetail as Case, Choice } from "../api";
import { decide, decisionError, getCase, getSandbox, loadError } from "../api";
import { FakeLabel, Severity, Status } from "../components/Badge";
import { Decision } from "../components/Decision";
import { SandboxState } from "../components/SandboxState";
import { exact, utc, words } from "../text";
import { useLoad } from "../useLoad";

interface Notice {
    kind: "good" | "neutral" | "warning" | "error";
    text: string;
}

const RESULTS: Record<string, (detail: string) => Notice> = {
    executed: (detail) => ({ kind: "good", text: `Executed: ${detail}` }),
    rejected: () => ({ kind: "neutral", text: "Rejected. Nothing was executed." }),
    refused: (detail) => ({ kind: "warning", text: `Refused, nothing was changed: ${detail}` }),
};

const HELPERS: Record<string, string> = {
    rag: "Documents (RAG)",
    kg: "Knowledge graph",
    threat_intel: "Threat intelligence",
};

export function CaseDetail({ caseId }: { caseId: string }) {
    const load = useCallback(() => getCase(caseId), [caseId]);
    const { data, error, reload } = useLoad(load, (item) => item.status === "running");
    const sandbox = useLoad(getSandbox);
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
        await Promise.all([reload(), sandbox.reload()]);
    }

    return (
        <>
            <p>
                <a href="#/">← All cases</a>
            </p>
            {error !== undefined && (
                <p className="notice error" role="alert">
                    {loadError(error)}
                </p>
            )}
            {!data && error === undefined && <p className="quiet">Loading…</p>}
            {data && <Sections item={data} />}
            {/* Next to the buttons, where the user is looking. */}
            {notice && (
                <p className={`notice ${notice.kind}`} role="status">
                    {notice.text}
                </p>
            )}
            {/* After a failed reload the case on screen may be old, so it cannot be decided. */}
            {data?.status === "waiting" && data.proposed_action && error === undefined && (
                <Decision
                    caseId={data.case_id}
                    proposed={data.proposed_action}
                    send={(choice, comment) => send(data, choice, comment)}
                />
            )}
            {data && <SandboxState data={sandbox.data} error={sandbox.error} />}
        </>
    );
}

function Sections({ item }: { item: Case }) {
    const { alert, initial_evidence: evidence } = item.input;
    const { verdict, proposed_action: proposed, execution_result: result } = item;
    const missing = <p className="quiet">Not available yet.</p>;
    return (
        <>
            <div className="heading">
                <h1>{alert.title}</h1>
                <FakeLabel source={item.source} />
                <Status value={item.status} />
            </div>
            <p className="quiet">{item.case_id}</p>
            {item.status === "running" && (
                <p className="notice neutral">The analysis is running. This page updates itself.</p>
            )}

            <section aria-labelledby="alert">
                <h2 id="alert">Alert</h2>
                <p>{alert.observation}</p>
                <dl className="facts">
                    <dt>Host</dt>
                    <dd>{alert.host}</dd>
                    <dt>Category</dt>
                    <dd>{words(alert.category)}</dd>
                    <dt>Initial severity</dt>
                    <dd>
                        <Severity value={alert.initial_severity} />
                    </dd>
                    <dt>Detector</dt>
                    <dd>{alert.source}</dd>
                    <dt>Detected</dt>
                    <dd>{utc(alert.detected_at)}</dd>
                    <dt>Assessed</dt>
                    <dd>{utc(item.input.assessment_at)}</dd>
                </dl>
                <h3>Initial evidence</h3>
                <ul>
                    {evidence.map((entry, index) => (
                        <li key={index}>
                            <strong>{entry.source}</strong>, {utc(entry.observed_at)}:{" "}
                            {entry.observation}
                        </li>
                    ))}
                </ul>
            </section>

            <section aria-labelledby="findings">
                <h2 id="findings">Findings</h2>
                {item.findings.length === 0 && missing}
                {item.findings.map((finding, index) => (
                    <div className="finding" key={index}>
                        <h3>{Object.hasOwn(HELPERS, finding.source) ? HELPERS[finding.source] : finding.source}</h3>
                        <p>{finding.summary}</p>
                        {finding.refs.length === 0 ? (
                            <p className="quiet">No reference</p>
                        ) : (
                            <ul className="refs">
                                {finding.refs.map((ref) => (
                                    <li key={`${ref.dataset}/${ref.record_id}`}>
                                        <code>
                                            {ref.dataset} / {ref.record_id}
                                        </code>
                                    </li>
                                ))}
                            </ul>
                        )}
                    </div>
                ))}
            </section>

            <section aria-labelledby="verdict">
                <h2 id="verdict">Verdict</h2>
                {verdict ? (
                    <>
                        <dl className="facts">
                            <dt>Classification</dt>
                            <dd>
                                <strong>{words(verdict.classification)}</strong>
                            </dd>
                            <dt>Severity</dt>
                            <dd>
                                {verdict.severity ? <Severity value={verdict.severity} /> : "None"}
                            </dd>
                            <dt>Confidence</dt>
                            <dd>{words(verdict.confidence)}</dd>
                        </dl>
                        <p>{verdict.explanation}</p>
                        {verdict.limitations.length > 0 && (
                            <>
                                <h3>Limitations</h3>
                                <ul>
                                    {verdict.limitations.map((text, index) => (
                                        <li key={index}>{text}</li>
                                    ))}
                                </ul>
                            </>
                        )}
                    </>
                ) : (
                    missing
                )}
            </section>

            <section aria-labelledby="action">
                <h2 id="action">Proposed action</h2>
                {proposed ? (
                    <dl className="facts">
                        <dt>Action</dt>
                        <dd>
                            <code>{exact(proposed.action)}</code>
                        </dd>
                        <dt>Target</dt>
                        <dd>
                            <code>{exact(proposed.target)}</code>
                        </dd>
                        <dt>Reason</dt>
                        <dd>{proposed.reason}</dd>
                    </dl>
                ) : (
                    missing
                )}
            </section>

            {result && (
                <section aria-labelledby="result">
                    <h2 id="result">{item.status === "waiting" ? "Last attempt" : "Result"}</h2>
                    <dl className="facts">
                        <dt>Status</dt>
                        <dd>
                            <Status value={result.status} />
                        </dd>
                        <dt>Detail</dt>
                        <dd>{result.detail}</dd>
                        {result.executed_at && (
                            <>
                                <dt>Time</dt>
                                <dd>{utc(result.executed_at)}</dd>
                            </>
                        )}
                    </dl>
                </section>
            )}
        </>
    );
}
