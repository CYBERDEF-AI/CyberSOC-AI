import { useCallback, useRef, useState } from "react";

import { type CaseDetail, getCase, getControls, listCases, loadError } from "../api";
import { ActionIcon } from "../components/ActionIcon";
import { SEVERITIES, Severity, Status, TestLabel } from "../components/Badge";
import { Loading } from "../components/Loading";
import { executedTarget } from "../components/Outcome";
import { casePage, pageParams } from "../navigation";
import { ACTIONS, CONTROLS, actionLabel, exact, utc } from "../text";
import { useLoad } from "../useLoad";

const SETTLED = ["executed", "rejected", "refused", "failed"];
const always = () => true;
const rank = (item: CaseDetail) => {
    const level = SEVERITIES.indexOf(item.input?.alert.initial_severity ?? "");
    return level === -1 ? SEVERITIES.length : level;
};

interface Control {
    list: string;
    target: string;
    /** The case that applied it. Missing if its record cannot be read. */
    item?: CaseDetail;
}

/** The actions: those that wait for a person, those in force, and those that never ran. */
export function Response() {
    const settled = useRef(new Map<string, CaseDetail>()); // a closed case never changes
    const load = useCallback(async () => {
        const [cases, lists] = await Promise.all([listCases(), getControls()]);
        const needed = cases.filter((item) => item.status !== "running" && (item.status !== "failed" || item.action_executed));
        const details = await Promise.all(needed.map(async ({ case_id: id, status }) => {
            const saved = settled.current.get(id);
            if (saved?.status === status) return saved;
            const detail = await getCase(id).catch(() => null); // one bad case must not hide the others
            if (detail && SETTLED.includes(detail.status)) settled.current.set(id, detail);
            return detail;
        }));
        return { lists, cases: details.filter((detail) => detail !== null) };
    }, []);
    const { data, error } = useLoad(load, always, 5000);
    return (
        <>
            <header className="page-heading">
                <div>
                    <h1>Response</h1>
                    <p className="quiet">Approve what the agents propose, and see every control that is in force.</p>
                </div>
            </header>
            {error !== undefined && <p className="notice error" role="alert">{loadError(error)}</p>}
            {!data && error === undefined && <Loading label="Loading the actions…" />}
            {data && <>
                <Pending cases={data.cases.filter((item) => item.status === "waiting").sort((a, b) => rank(a) - rank(b))} />
                <Active controls={controlsOf(data.lists, data.cases)} />
                <Stopped cases={data.cases.filter((item) => ["rejected", "refused"].includes(item.status))} />
            </>}
        </>
    );
}

/** Each target in the lists, with the first case that applied it. The newest control is first. */
function controlsOf(lists: Record<string, string[]>, cases: CaseDetail[]): Control[] {
    const time = (item?: CaseDetail) => item?.execution_result?.executed_at ?? "";
    const executed = cases
        .filter((item) => executedTarget(item) !== null)
        .sort((a, b) => time(a).localeCompare(time(b)));
    return Object.entries(lists)
        .flatMap(([list, targets]) => targets.map((target): Control => ({
            list,
            target,
            item: executed.find((item) => executedTarget(item) === target &&
                ACTIONS[item.proposed_action!.action]?.list === list),
        })))
        .sort((a, b) => time(b.item).localeCompare(time(a.item)));
}

function Pending({ cases }: { cases: CaseDetail[] }) {
    return (
        <section className="panel" aria-labelledby="pending">
            <h2 id="pending" className="panel-title">Waiting for your approval <small>{cases.length}</small></h2>
            {cases.length === 0 && <p className="quiet padded">Nothing is waiting for you.</p>}
            <ul className="pending-list">
                {cases.map((item) => (
                    <li key={item.case_id}>
                        {item.proposed_action && (
                            <p className="proposal">
                                <ActionIcon action={item.proposed_action.action} />
                                <strong>{actionLabel(item.proposed_action.action)}</strong>
                                <code className="target">{exact(item.proposed_action.target)}</code>
                            </p>
                        )}
                        <p className="pending-case">
                            <span className="level">{item.input && <Severity value={item.input.alert.initial_severity} />}</span>
                            <span>{item.input?.alert.title ?? item.case_id}</span>
                            <TestLabel source={item.source} />
                        </p>
                        <a className="button" href={casePage(item.case_id)}>Review</a>
                    </li>
                ))}
            </ul>
        </section>
    );
}

function Active({ controls }: { controls: Control[] }) {
    const [list, setList] = useState("");
    const [target] = useState(() => pageParams().get("target"));
    const visible = controls.filter((control) => !list || control.list === list);
    const count = (key: string) => controls.filter((control) => control.list === key).length;
    return (
        <section className="panel" aria-labelledby="active">
            <h2 id="active" className="panel-title">Active controls <small>{controls.length}</small></h2>
            <div className="tabs" aria-label="Type of control">
                <button aria-pressed={!list} onClick={() => setList("")}>All <small>{controls.length}</small></button>
                {Object.entries(CONTROLS).map(([key, { title }]) => (
                    <button key={key} aria-pressed={list === key} className={count(key) ? "" : "none"}
                        onClick={() => setList(key)}>{title} <small>{count(key)}</small></button>
                ))}
            </div>
            {visible.length === 0 ? (
                <p className="quiet padded">None. An approved action appears here as soon as it has run.</p>
            ) : (
                <div className="table">
                    <table className="rows control-rows" aria-label="Active controls">
                        <thead>
                            <tr><th>Target</th><th>Control</th><th>Since</th><th>Approved by</th><th>Case</th></tr>
                        </thead>
                        <tbody>
                            {visible.map(({ list: kind, target: name, item }) => (
                                <tr key={`${kind} ${name}`} data-arrived={name === target}>
                                    <td><code className="target">{exact(name)}</code></td>
                                    <td><span className="badge contained">
                                        {Object.hasOwn(CONTROLS, kind) ? CONTROLS[kind].one : exact(kind)}
                                    </span></td>
                                    <td className="time">
                                        {item?.execution_result?.executed_at ? utc(item.execution_result.executed_at, true) : "Not recorded"}
                                    </td>
                                    <td>{item?.decided?.decided_by ?? "Not recorded"}</td>
                                    <td>{item
                                        ? <a href={casePage(item.case_id)}>{item.input?.alert.title ?? item.case_id}</a>
                                        : "Not recorded"}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </section>
    );
}

function Stopped({ cases }: { cases: CaseDetail[] }) {
    if (cases.length === 0) return null;
    return (
        <section className="panel" aria-labelledby="stopped">
            <h2 id="stopped" className="panel-title">Not carried out <small>{cases.length}</small></h2>
            <div className="table">
                <table className="rows" aria-label="Not carried out">
                    <thead><tr><th>Proposed action</th><th>Outcome</th><th>Decided by</th><th>Case</th></tr></thead>
                    <tbody>
                        {cases.map((item) => (
                            <tr key={item.case_id}>
                                <td>{item.proposed_action && <>
                                    {actionLabel(item.proposed_action.action)} <code>{exact(item.proposed_action.target)}</code>
                                </>}</td>
                                <td><Status value={item.status} /></td>
                                <td>{item.decided?.decided_by ?? "Not recorded"}</td>
                                <td><a href={casePage(item.case_id)}>{item.input?.alert.title ?? item.case_id}</a></td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </section>
    );
}
