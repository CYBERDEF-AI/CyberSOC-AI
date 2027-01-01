import { useEffect, useState } from "react";

import { type CaseSummary, loadError } from "../api";
import { useCases } from "../cases";
import {
    ActionExecutedLabel, NotSearchedLabel, SEVERITIES, STATUS_LABELS, Severity, Status, TestLabel,
} from "../components/Badge";
import { Loading } from "../components/Loading";
import { StartCase } from "../components/StartCase";
import { casePage, pageParams, setPageParams } from "../navigation";
import { utc, words } from "../text";

const rank = (status: string) => status === "waiting" ? 0 : status === "running" ? 1 : 2;
const severity = (value: string | null) => {
    const index = SEVERITIES.indexOf(value ?? "");
    return index === -1 ? SEVERITIES.length : index;
};
const newest = (a: CaseSummary, b: CaseSummary) =>
    (b.detected_at ?? "").localeCompare(a.detected_at ?? "");

export function compareCases(a: CaseSummary, b: CaseSummary) {
    return rank(a.status) - rank(b.status) || severity(a.severity) - severity(b.severity) || newest(a, b);
}

let returnScroll = 0;

export function CaseList() {
    const cases = useCases();
    return (
        <>
            <header className="page-heading">
                <div>
                    <h1>Cases</h1>
                    <p className="quiet">Every investigation, with the ones that need you first.</p>
                </div>
                <StartCase />
            </header>
            {cases.error !== undefined && (
                <p className="notice error" role="alert">
                    {loadError(cases.error)} {cases.updated !== undefined && `Last updated ${utc(new Date(cases.updated).toISOString(), true)}.`}
                </p>
            )}
            {!cases.data && cases.error === undefined && <Loading label="Loading cases…" />}
            {cases.data && <Queue cases={cases.data} />}
        </>
    );
}

function Queue({ cases }: { cases: CaseSummary[] }) {
    const [search, setSearch] = useState(() => pageParams().get("q") ?? "");
    const [status, setStatus] = useState(() => pageParams().get("status") ?? "");
    const [level, setLevel] = useState(() => pageParams().get("severity") ?? "");
    const [sort, setSort] = useState(() => pageParams().get("sort") ?? "");
    useEffect(() => {
        if (returnScroll) window.scrollTo(0, returnScroll);
        returnScroll = 0;
    }, []);
    const update = (key: string, value: string, setter: (next: string) => void) => {
        setter(value);
        setPageParams({ [key]: value });
    };
    const term = search.trim().toLowerCase();
    const visible = cases.filter(
        (item) =>
            (!status || item.status === status) &&
            (!level || item.severity === level) &&
            [item.case_id, item.title, item.host].some((value) =>
                value?.toLowerCase().includes(term),
            ),
    ).sort(sort === "newest" ? newest : sort === "severity"
        ? (a, b) => severity(a.severity) - severity(b.severity) || newest(a, b)
        : compareCases);

    if (cases.length === 0)
        return (
            <div className="panel empty">
                <p><strong>There is no case yet</strong></p>
                <p className="quiet">Start an investigation from the alert queue. It appears here at once.</p>
                <a className="button" href="#/">Open the alert queue</a>
            </div>
        );
    return (
        <div className="panel">
            <div className="tabs" aria-label="Case status">
                {[["", "All"], ...Object.entries(STATUS_LABELS)].map(([value, label]) => {
                    const count = cases.filter((item) => !value || item.status === value).length;
                    return (
                        <button key={value} aria-pressed={status === value} className={count ? "" : "none"}
                            onClick={() => update("status", value, setStatus)}>
                            {label} <small>{count}</small>
                        </button>
                    );
                })}
            </div>
            <div className="toolbar">
                <input aria-label="Search cases" type="search" placeholder="Search by title, host or ID"
                    value={search} onChange={(event) => update("q", event.target.value, setSearch)} />
                <select aria-label="Filter by severity" value={level}
                    onChange={(event) => update("severity", event.target.value, setLevel)}>
                    <option value="">All severities</option>
                    {SEVERITIES.map((value) => <option key={value} value={value}>{words(value)}</option>)}
                </select>
                <select aria-label="Sort cases" value={sort}
                    onChange={(event) => update("sort", event.target.value, setSort)}>
                    <option value="">Needs you first</option>
                    <option value="newest">Newest first</option>
                    <option value="severity">Highest severity</option>
                </select>
                <output>{visible.length} of {cases.length}</output>
            </div>
            {visible.length === 0 ? (
                <div className="empty">
                    <p><strong>No matching cases</strong></p>
                    <p className="quiet">Try a different search, status or severity.</p>
                </div>
            ) : (
                <div className="table">
                    <table className="rows case-rows" aria-label="Cases">
                        <thead>
                            <tr>
                                <th scope="col">Case</th>
                                <th scope="col">Alert</th>
                                <th scope="col">Severity</th>
                                <th scope="col">Host</th>
                                <th scope="col">Detected</th>
                                <th scope="col">Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            {visible.map((item) => (
                                <tr key={item.case_id}>
                                    <td className="case-id">
                                        <a className="row-link" href={casePage(item.case_id)}
                                            onClick={() => { returnScroll = window.scrollY; }}>{item.case_id}</a>
                                    </td>
                                    <td className="title">
                                        <strong>{item.title ?? "This case cannot be read."}</strong>
                                        <TestLabel source={item.source} />
                                        <NotSearchedLabel show={item.not_searched} />
                                    </td>
                                    <td>{item.severity && <Severity value={item.severity} />}</td>
                                    <td><code>{item.host}</code></td>
                                    <td className="time">{item.detected_at && utc(item.detected_at)}</td>
                                    <td className="status">
                                        <Status value={item.status} />
                                        <ActionExecutedLabel
                                            show={item.action_executed && item.status !== "executed"}
                                        />
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}
