import { ArrowDown, Search, X } from "lucide-react";
import { type KeyboardEvent, useRef, useState } from "react";

import { type AlertSummary, type CaseSummary, getControls, listAlerts, loadError, startCase, startError } from "../api";
import { caseOf, useCases } from "../cases";
import { SEVERITIES, Severity, Status, TestLabel } from "../components/Badge";
import { Loading } from "../components/Loading";
import { casePage, pageParams, setPageParams } from "../navigation";
import { exact, shortHost, utc, words } from "../text";
import { useLoad } from "../useLoad";

const UNKNOWN = "Unknown detector";
const rank = (alert: AlertSummary) => {
    const level = SEVERITIES.indexOf(alert.severity);
    return level < 0 ? SEVERITIES.length : level;
};
const detectorOf = (alert: AlertSummary) => alert.detector ? words(alert.detector) : UNKNOWN;

const shortDate = new Intl.DateTimeFormat("en-GB", {
    timeZone: "UTC", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit",
});

export function AlertQueue() {
    const { data, error, reload } = useLoad(listAlerts);
    const controls = useLoad(getControls);
    const cases = useCases();
    const [query, setQuery] = useState("");
    const [detector, setDetector] = useState("");
    const [severity, setSeverity] = useState(() => pageParams().get("severity") ?? "");
    const [sort, setSort] = useState("newest");
    const [selection, setSelection] = useState<string | null>(null);
    const [closed, setClosed] = useState(false);
    const [starting, setStarting] = useState(false);
    const [problem, setProblem] = useState("");
    const rowButtons = useRef(new Map<string, HTMLButtonElement>());

    const byDetector = new Map<string, number>();
    for (const alert of data ?? [])
        byDetector.set(detectorOf(alert), (byDetector.get(detectorOf(alert)) ?? 0) + 1);
    const sources = [...byDetector.keys()].sort();
    const search = query.trim().toLowerCase();
    const matching = (data ?? []).filter((alert) =>
        (!detector || detectorOf(alert) === detector) &&
        [alert.title, alert.host, alert.alert_id, alert.detector].some((value) => value?.toLowerCase().includes(search)),
    );
    const rows = matching.filter((alert) => !severity || alert.severity === severity).sort((a, b) => {
        const date = (Date.parse(b.detected_at) || 0) - (Date.parse(a.detected_at) || 0);
        if (sort === "oldest") return -date;
        if (sort === "severity") return rank(a) - rank(b) || date;
        return date;
    });
    const selected = rows.find((row) => row.alert_id === selection) ?? rows[0];
    const inspected = !closed && selected;
    const isolated = new Set(controls.data?.isolated_hosts);
    const running = cases.data?.filter((item) => item.status === "running").length ?? 0;

    function select(id: string) {
        if (starting) return;
        setSelection(id);
        setClosed(false);
        setProblem("");
    }

    function navigate(event: KeyboardEvent<HTMLButtonElement>, index: number) {
        if (starting) return;
        const next = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: rows.length - 1 }[event.key];
        if (next === undefined) return;
        event.preventDefault();
        const row = rows[Math.max(0, Math.min(rows.length - 1, next))];
        select(row.alert_id);
        rowButtons.current.get(row.alert_id)?.focus();
    }

    function filter(set: (value: string) => void, value: string) {
        set(value);
        setProblem("");
    }

    async function start(alert: AlertSummary) {
        if (starting || error !== undefined || !alert.can_start) return;
        setStarting(true);
        setProblem("");
        try {
            const result = await startCase(alert.alert_id);
            window.location.hash = casePage(result.case_id);
            void cases.reload();
        } catch (failure) {
            setProblem(startError(failure));
            await Promise.all([reload(), cases.reload()]);
        } finally {
            setStarting(false);
        }
    }

    return <>
        <header className="page-heading">
            <div>
                <h1>Alerts</h1>
                <p className="quiet">Choose a detection and let the agents investigate it. You decide what happens next.</p>
            </div>
        </header>
        {error !== undefined && <p className="notice error" role="alert">
            {loadError(error)} <button onClick={() => void reload()}>Retry</button>
        </p>}
        {!data && error === undefined && <Loading label="Loading alerts…" />}
        {data && <div className={`alert-workspace panel ${inspected ? "" : "no-inspector"}`}>
            <aside className="alert-sources" aria-label="Detectors">
                <h2>Detectors</h2>
                {["", ...sources].map((source) => <button key={source} aria-pressed={detector === source}
                    disabled={starting} onClick={() => filter(setDetector, source)}>
                    {source || "All"} <small>{byDetector.get(source) ?? data.length}</small>
                </button>)}
            </aside>
            <div className="alert-list">
                <div className="toolbar">
                    <label className="search-field">
                        <Search size={16} aria-hidden="true" />
                        <input aria-label="Search alerts" placeholder="Search by title, host or ID" type="search"
                            disabled={starting} value={query} onChange={(event) => filter(setQuery, event.target.value)} />
                    </label>
                    <select aria-label="Sort alerts" disabled={starting} value={sort}
                        onChange={(event) => setSort(event.target.value)}>
                        <option value="newest">Newest first</option><option value="oldest">Oldest first</option>
                        <option value="severity">Highest severity</option>
                    </select>
                </div>
                <div className="tabs" aria-label="Severity">
                    {["", ...SEVERITIES].map((level) => <button key={level} aria-pressed={severity === level}
                        disabled={starting} onClick={() => {
                            filter(setSeverity, level);
                            setPageParams({ severity: level });
                        }}>
                        {level ? <Severity value={level} /> : "All"}{" "}
                        <small>{matching.filter((item) => !level || item.severity === level).length}</small>
                    </button>)}
                </div>
                {rows.length === 0 && <div className="empty">
                    <p><strong>{data.length ? "No matching alerts" : "No alerts"}</strong></p>
                    <p className="quiet">{data.length ? "Try a different search, detector or severity." : "New detections appear here."}</p>
                </div>}
                {rows.length > 0 && <div className="table"><table className="rows alert-rows" aria-label="Alerts">
                    <thead><tr>
                        <th aria-sort={sort === "severity" ? "descending" : "none"}>Severity</th>
                        <th>Detection</th>
                        <th>Host</th>
                        <th aria-sort={sort === "severity" ? "none" : sort === "oldest" ? "ascending" : "descending"}>
                            Detected (UTC) {sort === "newest" && <ArrowDown size={12} aria-hidden="true" />}
                        </th>
                        <th>Case</th>
                    </tr></thead>
                    <tbody>{rows.map((alert, index) => {
                        const active = Boolean(inspected && selected.alert_id === alert.alert_id);
                        const found = caseOf(alert.alert_id, cases.data);
                        return <tr key={alert.alert_id} data-selected={active}>
                            <td><Severity value={alert.severity} /></td>
                            <td className="title"><button className="row-link" aria-pressed={active}
                                tabIndex={selected.alert_id === alert.alert_id ? 0 : -1}
                                ref={(node) => { if (node) rowButtons.current.set(alert.alert_id, node); else rowButtons.current.delete(alert.alert_id); }}
                                onClick={() => select(alert.alert_id)} onKeyDown={(event) => navigate(event, index)}>
                                {alert.title}
                            </button><small>{detectorOf(alert)}</small></td>
                            <td><code title={exact(alert.host)}>{shortHost(alert.host)}</code>
                                {isolated.has(alert.host) && <span className="badge contained">Isolated</span>}</td>
                            <td className="time"><time dateTime={alert.detected_at}>{alert.detected_at ? shortDate.format(new Date(alert.detected_at)) : "—"}</time></td>
                            <td className="status">{found ? <Status value={found.status} /> : <span className="quiet">New</span>}</td>
                        </tr>;
                    })}</tbody>
                </table></div>}
            </div>
            {inspected && <Inspector key={selected.alert_id} alert={selected} found={caseOf(selected.alert_id, cases.data)}
                isolated={isolated.has(selected.host)} running={running} starting={starting} problem={problem}
                blocked={error !== undefined} start={() => void start(selected)} close={() => {
                    setClosed(true);
                    rowButtons.current.get(selected.alert_id)?.focus();
                }} />}
        </div>}
    </>;
}

function Inspector({ alert, found, isolated, running, starting, problem, blocked, start, close }: {
    alert: AlertSummary;
    found?: CaseSummary;
    isolated: boolean;
    running: number;
    starting: boolean;
    problem: string;
    blocked: boolean;
    start: () => void;
    close: () => void;
}) {
    return (
        <aside className="alert-inspector" aria-labelledby="inspector-heading">
            <div className="inspector-body">
                <div className="inspector-top">
                    <Severity value={alert.severity} />
                    <code className="quiet">{alert.alert_id}</code>
                    <TestLabel source={alert.source} />
                    <button className="icon" aria-label="Close details" disabled={starting} onClick={close}>
                        <X size={16} aria-hidden="true" />
                    </button>
                </div>
                <h2 id="inspector-heading">{alert.title}</h2>
                {alert.observation && <p>{alert.observation}</p>}
                <dl className="facts">
                    <dt>Host</dt>
                    <dd><code>{exact(alert.host)}</code> {isolated && <span className="badge contained">Isolated</span>}</dd>
                    <dt>Detector</dt><dd>{detectorOf(alert)}</dd>
                    {alert.category && <><dt>Category</dt><dd>{words(alert.category)}</dd></>}
                    {alert.detected_at && <><dt>Detected</dt><dd>{utc(alert.detected_at)}</dd></>}
                </dl>
                <h3>Initial evidence</h3>
                {alert.initial_evidence?.length ? alert.initial_evidence.map((entry, index) => (
                    <article className="evidence-record" key={index}>
                        <h4><code className="evidence-id">E{index + 1}</code> {words(entry.source)}</h4>
                        <p>{entry.observation}</p>
                    </article>
                )) : <p className="quiet">No initial evidence.</p>}
            </div>
            <div className="inspector-action">
                {problem && <p className="notice error" role="alert">{problem}</p>}
                {alert.can_start ? <>
                    <button className="primary" disabled={starting || blocked} onClick={start}>
                        {starting ? "Starting…" : "Start investigation"}
                    </button>
                    {running > 0 && <p className="quiet small">
                        {running === 1 ? "One investigation is running." : `${running} investigations are running.`} {running === 1 ? "This one starts after it." : "This one starts after them."}
                    </p>}
                </> : found
                    ? <a className="button primary" href={casePage(found.case_id)}>Open the case</a>
                    : <a className="button" href="#/cases">View cases</a>}
            </div>
        </aside>
    );
}
