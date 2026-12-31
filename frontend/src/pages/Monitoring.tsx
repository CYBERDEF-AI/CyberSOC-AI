import type { ReactNode } from "react";

import { type Monitoring as Data, getMonitoring, loadError } from "../api";
import { FakeLabel, Status } from "../components/Badge";
import { exact, words } from "../text";
import { useLoad } from "../useLoad";

const ERRORS: Record<string, string> = {
    api: "The model server gave an error",
    cut: "The answer was too long",
    invalid: "The answer had a wrong format",
    error: "Another error",
};
const USES: Record<string, string> = {
    app: "In use",
    evaluation: "Evaluation only",
    none: "Not used by the app",
};
const known = (names: Record<string, string>, value: string) =>
    Object.hasOwn(names, value) ? names[value] : value;

/** 23418 as "23.4 s". */
function time(ms: number | null): string {
    if (ms === null) return "–";
    return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

/** Numbers about the agents and the prompts. It changes nothing. */
export function Monitoring() {
    const { data, error, reload } = useLoad(getMonitoring);
    return (
        <>
            <div className="heading">
                <h1>Monitoring</h1>
                {data && <FakeLabel source={data.source} />}
                <button className="start" onClick={() => void reload()}>
                    Reload
                </button>
            </div>
            {error !== undefined && (
                <p className="notice error" role="alert">
                    {loadError(error)}
                </p>
            )}
            {!data && error === undefined && <p className="quiet">Loading…</p>}
            {data && <Numbers data={data} />}
        </>
    );
}

function Numbers({ data }: { data: Data }) {
    return (
        <>
            <section>
                <h2>Cases</h2>
                <dl className="tiles">
                    {Object.entries(data.statuses).map(([status, count]) => (
                        <div key={status}>
                            <dt>
                                <Status value={status} />
                            </dt>
                            <dd>{count}</dd>
                        </div>
                    ))}
                </dl>
            </section>
            <section>
                <h2>Human decisions</h2>
                <dl className="tiles">
                    <div>
                        <dt>Approved</dt>
                        <dd>{data.approved}</dd>
                    </div>
                    <div>
                        <dt>Rejected</dt>
                        <dd>{data.rejected}</dd>
                    </div>
                </dl>
            </section>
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
            <Table
                title="Time per step"
                heads={["Step", "#Runs", "#Errors", "#Median", "#Longest"]}
                empty="No step has run yet."
            >
                {data.steps.map((row) => (
                    <tr key={row.step}>
                        <td>{words(row.step)}</td>
                        <td className="number">{row.runs}</td>
                        <td className="number">{row.errors}</td>
                        <td className="number">{time(row.median_ms)}</td>
                        <td className="number">{time(row.longest_ms)}</td>
                    </tr>
                ))}
            </Table>
            <p className="quiet">
                Times are for steps without an error. The time that a person takes to decide is not
                measured.
            </p>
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
                prompt or model.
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
        </>
    );
}

/** A head that starts with # is a column of numbers. */
function Table(props: { title: string; heads: string[]; empty: string; children: ReactNode[] }) {
    if (props.children.length === 0)
        return (
            <section>
                <h2>{props.title}</h2>
                <p className="quiet">{props.empty}</p>
            </section>
        );
    return (
        <div className="table">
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
