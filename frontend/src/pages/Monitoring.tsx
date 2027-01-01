import { type ReactNode, useState } from "react";

import { type Monitoring as Data, getMonitoring, loadError } from "../api";
import { Loading } from "../components/Loading";
import { Status, TestLabel } from "../components/Badge";
import { pageParams, setPageParams } from "../navigation";
import { ERRORS, TOOLS, exact, known, time, utc, words } from "../text";
import { useLoad } from "../useLoad";

const tabs = [
    ["overview", "Overview"], ["agents", "Agents"], ["tools", "Tools"],
    ["quality", "Quality and safety"], ["versions", "Models and versions"],
];

const USES: Record<string, string> = {
    app: "In use",
    evaluation: "Evaluation only",
    none: "Not used by the app",
};

/** A count never stands alone: "1 of 3". */
const of = (count: number, total: number) => `${count} of ${total}`;

/** Numbers about the agents and the prompts. It changes nothing. */
export function Monitoring() {
    const { data, error, reload, updated } = useLoad(getMonitoring, () => true, 30000);
    const [tab, setTab] = useState(() => pageParams().get("tab") ?? "overview");
    return (
        <>
            <header className="page-heading">
                <div>
                    <h1>AI monitoring</h1>
                    <p className="quiet">How the agents and the model perform, and where they fail.</p>
                </div>
                <div className="heading-actions">
                    {data && <TestLabel source={data.source} />}
                    {updated && <span className="quiet small">Updated {utc(new Date(updated).toISOString(), true).slice(11)}</span>}
                    <button onClick={() => void reload()}>Reload</button>
                </div>
            </header>
            {error !== undefined && (
                <p className="notice error" role="alert">
                    {loadError(error)}
                </p>
            )}
            {!data && error === undefined && <Loading label="Loading monitoring…" />}
            <div className="tabs page-tabs" aria-label="Monitoring views">
                {tabs.map(([id, label]) => <button key={id} aria-pressed={id === tab} onClick={() => {
                    setTab(id);
                    setPageParams({ tab: id });
                }}>{label}</button>)}
            </div>
            {data && <Numbers data={data} tab={tab} />}
        </>
    );
}

function Numbers({ data, tab }: { data: Data; tab: string }) {
    const cases = Object.values(data.statuses).reduce((sum, count) => sum + count, 0);
    const decisions = data.approved + data.rejected;
    const slowest = Math.max(1, ...data.steps.map((row) => row.median_ms ?? 0));
    return (
        <>
            <div hidden={tab !== "overview"}>
            <div className="monitor-overview">
                <section className="panel padded case-stats">
                    <h2>Cases</h2>
                    <dl className="stats">
                        {Object.entries(data.statuses).map(([status, count]) => (
                            <div key={status}>
                                <dt>
                                    <Status value={status} />
                                </dt>
                                <dd>{of(count, cases)}</dd>
                            </div>
                        ))}
                    </dl>
                </section>
                <section className="panel padded">
                    <h2>Human decisions</h2>
                    <dl className="stats">
                        <div>
                            <dt>Approved</dt>
                            <dd>{recorded(data.approved, decisions)}</dd>
                        </div>
                        <div>
                            <dt>Rejected</dt>
                            <dd>{recorded(data.rejected, decisions)}</dd>
                        </div>
                    </dl>
                    <p className="quiet">
                        A rejection does not prove that the model was wrong, and an approval does not prove
                        that it was right.
                    </p>
                </section>
            </div>
            <Table title="Failed cases" heads={["Case", "Step", "Error"]} empty="No case failed.">
                {data.failed.map((item) => (
                    <tr key={item.case_id}>
                        <td>
                            <a href={`#/cases/${encodeURIComponent(item.case_id)}`}>{item.case_id}</a>
                        </td>
                        <td>{item.step ? words(item.step) : "Not in the audit log"}</td>
                        <td>{item.error ? known(ERRORS, item.error) : "See the server log"}</td>
                    </tr>
                ))}
            </Table>
            </div>
            <div hidden={tab !== "quality"}>
            <Table
                title="Answer checks"
                heads={["Prompt", "#Unknown ID cited", "#No ID in brackets", "#Target not in the alert"]}
                empty="No answer to check yet."
            >
                {data.checks.map((row, index) => (
                    <tr key={index}>
                        <td>
                            {row.prompt_version ? exact(row.prompt_version) : "Not in the audit log"}
                        </td>
                        <td className="number">{of(row.unknown_ids, row.answers)}</td>
                        <td className="number">{of(row.no_ids, row.answers)}</td>
                        <td className="number">{of(row.targets_not_in_alert, row.containments)}</td>
                    </tr>
                ))}
            </Table>
            <p className="notice">
                <strong>Zero does not mean “no hallucination”.</strong> These checks only find cited ids
                that do not exist and targets that the alert does not name. They cannot see a false
                sentence with a real id, or a target that an attacker wrote in the alert. An id without
                brackets is not checked. Targets are counted only for answers that block, isolate or
                disable something.
            </p>
            <p>Blocked approvals: {recorded(data.tool_calls.blocked, data.tool_calls.approvals)}</p>
            </div>
            <div hidden={tab !== "agents"}>
            <section className="panel padded">
                <h2>Median time of each step</h2>
                <ul className="bars">
                    {data.steps.map((row) => <li key={row.step}><div>
                        <span className="bar-label">{words(row.step)}</span>
                        <span className="bar"><i style={{ width: `${((row.median_ms ?? 0) / slowest) * 100}%` }} /></span>
                        <span className="bar-value">{time(row.median_ms)}</span>
                    </div></li>)}
                </ul>
            </section>
            <Table
                title="Errors per step"
                heads={["Step", "#Wrong format", "#Too long", "#Model server", "#Other"]}
                empty="No step has run yet."
            >
                {data.steps.map((row) => (
                    <tr key={row.step}>
                        <td>{words(row.step)}</td>
                        {[row.invalid, row.cut, row.api, row.other].map((count, index) => (
                            <td key={index} className="number">
                                {of(count, row.runs)}
                            </td>
                        ))}
                    </tr>
                ))}
            </Table>
            <Table
                title="Time per step"
                heads={["Step", "#Runs without an error", "#Median", "#Longest"]}
                empty="No step has run yet."
            >
                {data.steps.map((row) => (
                    <tr key={row.step}>
                        <td>{words(row.step)}</td>
                        <td className="number">{of(row.runs - row.errors, row.runs)}</td>
                        <td className="number">{time(row.median_ms)}</td>
                        <td className="number">{time(row.longest_ms)}</td>
                    </tr>
                ))}
            </Table>
            <p className="quiet">
                Times are for steps without an error. The time that a person takes to decide is on
                the page of each case.
            </p>
            </div>
            <div hidden={tab !== "tools"}><ToolCalls data={data.tool_calls} /></div>
            <div hidden={tab !== "versions"}>
            <Table
                title="Model calls"
                heads={["Step", "Prompt", "Model", "#Calls", "#Median", "#Prompt tokens", "#Answer tokens"]}
                empty="No model call has given an answer yet."
            >
                {data.calls.map((row, index) => (
                    <tr key={index}>
                        <td>{words(row.step)}</td>
                        <td>{row.prompt_version && exact(row.prompt_version)}</td>
                        <td>{exact(row.model)}</td>
                        <td className="number">{row.calls}</td>
                        <td className="number">{time(row.median_ms)}</td>
                        <td className="number">{row.median_prompt_tokens}</td>
                        <td className="number">{row.median_answer_tokens}</td>
                    </tr>
                ))}
            </Table>
            <p className="quiet">
                Token numbers are medians. A failed call is not here: the audit log does not name its
                prompt or model. The table “Tool calls” counts it, for cases with a trace.
            </p>
            <Table title="Prompt files" heads={["Version", "Use", "SHA-256"]} empty="No prompt file.">
                {data.prompts.map((file) => (
                    <tr key={file.version}>
                        <td>{exact(file.version)}</td>
                        <td>{known(USES, file.use)}</td>
                        <td>
                            <code title={file.sha256}>{file.sha256.slice(0, 12)}</code>
                        </td>
                    </tr>
                ))}
            </Table>
            <p className="quiet">
                The hash is of the file as it is now. The audit log keeps only the version of a prompt.
            </p>
            </div>
        </>
    );
}

/** Totals of the traces. An old case has none, so it must never look like a case without failures. */
function ToolCalls({ data }: { data: Data["tool_calls"] }) {
    const { cases, not_traced: missing } = data;
    return (
        <>
            <Table
                title="Tool calls"
                heads={["Tool", "#Failed", "Failure rate", "#Median", "Types of error"]}
                empty="No tool."
            >
                {data.tools.map((row) => (
                    <tr key={row.tool}>
                        <td>{known(TOOLS, row.tool)}</td>
                        <td className="number">{recorded(row.failed, row.calls)}</td>
                        <td className="number">{row.calls ? `${(row.failed / row.calls * 100).toFixed(1)}%` : "—"}</td>
                        <td className="number">{time(row.median_ms)}</td>
                        <td>{row.calls === 0 ? "–" : errorTypes(row.errors)}</td>
                    </tr>
                ))}
            </Table>
            {missing > 0 && (
                <p className="notice">
                    <strong>{of(missing, cases)} cases have no trace.</strong> They are older than it.
                    Their calls are not counted here, and nobody knows if one of them failed.
                </p>
            )}
            <p className="quiet">
                {missing === 0 && cases > 0 && "Every case has a trace. "}
                The median is of the calls that worked. In the first traces, a threat intelligence
                search is counted as a graph search.
            </p>
            <section className="panel padded">
                <h2>Model not ready and blocked approvals</h2>
                <dl className="stats">
                    <div>
                        <dt>Cases with a trace: model not ready</dt>
                        <dd>{recorded(data.not_ready, cases - missing)}</dd>
                    </div>
                    <div>
                        <dt>Tries to approve: blocked</dt>
                        <dd>{recorded(data.blocked, data.approvals)}</dd>
                    </div>
                </dl>
            </section>
        </>
    );
}

/** "0 of 0" would look like a good result. */
const recorded = (count: number, total: number) => (total === 0 ? "none recorded" : of(count, total));

function errorTypes(errors: Record<string, number>): string {
    const types = Object.entries(errors);
    if (types.length === 0) return "None";
    return types.map(([type, count]) => `${known(ERRORS, exact(type))}: ${count}`).join("; ");
}

/** A head that starts with # is a column of numbers. */
function Table(props: { title: string; heads: string[]; empty: string; children: ReactNode[] }) {
    if (props.children.length === 0)
        return (
            <section className="panel padded">
                <h2>{props.title}</h2>
                <p className="quiet">{props.empty}</p>
            </section>
        );
    return (
        <div className="panel table">
            <table>
                <caption>{props.title}</caption>
                <thead>
                    <tr>
                        {props.heads.map((head) => (
                            <th key={head} className={head.startsWith("#") ? "number" : undefined}>
                                {head.replace("#", "")}
                            </th>
                        ))}
                    </tr>
                </thead>
                <tbody>{props.children}</tbody>
            </table>
        </div>
    );
}
