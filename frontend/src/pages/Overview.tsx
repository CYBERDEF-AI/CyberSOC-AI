import type { ReactNode } from "react";

import { getActivity, getControls, getMonitoring, listAlerts, loadError } from "../api";
import { useCases } from "../cases";
import { SEVERITIES, Severity, Status, TestLabel } from "../components/Badge";
import { casePage } from "../navigation";
import { CONTROLS, clock, exact, outcomeLabel, shortHost, time, utc, words } from "../text";
import { useLoad } from "../useLoad";
import { EVENTS } from "./ActivityLog";
import { compareCases } from "./CaseList";

const always = () => true;
const recent = () => getActivity(new URLSearchParams({ limit: "7" }));

/** The state of the operation on one screen: what is open, what needs a person, what is in force. */
export function Overview() {
    const cases = useCases();
    const alerts = useLoad(listAlerts, always, 10_000);
    const controls = useLoad(getControls, always, 10_000);
    const activity = useLoad(recent, always, 10_000);
    const monitoring = useLoad(getMonitoring, always, 30_000);
    const all = cases.data ?? [];
    const withStatus = (status: string) => cases.data && all.filter((item) => item.status === status).length;
    const inForce = Object.entries(controls.data ?? {}).flatMap(([list, targets]) => targets.map((target) => ({ list, target })));
    const figures = [
        { label: "Open alerts", count: alerts.data?.filter((item) => item.can_start).length, href: "#/", note: alerts.data ? `of ${alerts.data.length} detections` : "of all detections" },
        { label: "Investigating", count: withStatus("running"), href: "#/cases?status=running", note: "by the agents" },
        { label: "Awaiting approval", count: withStatus("waiting"), href: "#/cases?status=waiting", note: "by an analyst", urgent: true },
        { label: "Active controls", count: controls.data && inForce.length, href: "#/response", note: "blocks, isolations, tickets" },
    ];
    const attention = all.filter((item) => ["waiting", "running"].includes(item.status)).sort(compareCases).slice(0, 6);
    return (
        <>
            <header className="page-heading">
                <h1>Overview</h1>
                {all.some((item) => item.source === "fake") && <TestLabel source="fake" />}
            </header>
            {cases.error !== undefined && <p className="notice error" role="alert">{loadError(cases.error)}</p>}
            <div className="figures panel">
                {figures.map(({ label, count, href, note, urgent }) => (
                    <a key={label} href={href} className={urgent && count ? "urgent" : undefined}>
                        <span>{label}</span>
                        <strong>{count ?? "–"}</strong>
                        <small>{note}</small>
                    </a>
                ))}
            </div>
            <div className="overview-grid">
                <div className="overview-stack">
                    <Panel id="attention" title="Needs attention" link={["All cases", "#/cases"]}>
                        {attention.length === 0 && <p className="quiet">
                            {cases.data ? "No case needs you now." : "The cases are not available."}
                        </p>}
                        <ul className="attention">
                            {attention.map((item) => (
                                <li key={item.case_id}>
                                    <a href={casePage(item.case_id)}>
                                        <strong>{item.title ?? item.case_id}</strong>
                                        <code>{item.host && shortHost(item.host)}</code>
                                        {item.severity && <Severity value={item.severity} />}
                                        <Status value={item.status} />
                                    </a>
                                </li>
                            ))}
                        </ul>
                    </Panel>
                    <Panel id="recent" title="Recent activity" link={["Activity log", "#/activity"]}>
                        {activity.data?.events.length === 0 && <p className="quiet">No activity yet.</p>}
                        {!activity.data && <p className="quiet">The activity is not available.</p>}
                        <ol className="feed">
                            {activity.data?.events.map((event) => (
                                <li key={event.event_id} className={`${event.kind} ${event.outcome ?? ""}`}>
                                    <time dateTime={event.at} title={utc(event.at, true)}>{clock(event.at)}</time>
                                    <span>
                                        {Object.hasOwn(EVENTS, event.kind) ? EVENTS[event.kind] : exact(event.kind)}
                                        {event.outcome && <strong> {outcomeLabel(event.outcome)}</strong>}
                                    </span>
                                    <a href={casePage(event.case_id)}>{exact(event.case_id)}</a>
                                </li>
                            ))}
                        </ol>
                    </Panel>
                    <Panel id="speed" title="Investigation speed" link={["AI monitoring", "#/monitoring"]}>
                        <Speed steps={monitoring.data?.steps} />
                    </Panel>
                </div>
                <div className="overview-stack">
                    <Panel id="controls" title="Active controls" link={["Response", "#/response"]}>
                        {inForce.length === 0 && <p className="quiet">
                            {controls.data ? "None. Approved actions appear here." : "The controls are not available."}
                        </p>}
                        <ul className="in-force">
                            {inForce.slice(0, 6).map(({ list, target }) => (
                                <li key={`${list} ${target}`}>
                                    <a href={`#/response?target=${encodeURIComponent(target)}`}><code className="target">{exact(target)}</code></a>
                                    <span className="badge contained">{Object.hasOwn(CONTROLS, list) ? CONTROLS[list].one : exact(list)}</span>
                                </li>
                            ))}
                        </ul>
                    </Panel>
                    <Panel id="severity" title="Alerts by severity" link={["All alerts", "#/"]}>
                        {alerts.data
                            ? <Bars rows={SEVERITIES.map((level) => ({
                                key: level,
                                label: <Severity value={level} />,
                                value: alerts.data!.filter((item) => item.severity === level).length,
                                className: `severity-${level}`,
                                href: `#/?severity=${level}`,
                            }))} />
                            : <p className="quiet">The alerts are not available.</p>}
                    </Panel>
                    <Panel id="hosts" title="Hosts with the most alerts" link={["Knowledge graph", "#/graph"]}>
                        <Hosts hosts={alerts.data?.map((item) => item.host) ?? []} isolated={controls.data?.isolated_hosts ?? []} />
                    </Panel>
                </div>
            </div>
        </>
    );
}

function Panel({ id, title, link, children }: {
    id: string;
    title: string;
    link: [string, string];
    children: ReactNode;
}) {
    return (
        <section className="panel padded" aria-labelledby={id}>
            <div className="panel-head"><h2 id={id}>{title}</h2><a href={link[1]}>{link[0]}</a></div>
            {children}
        </section>
    );
}

interface Bar {
    key: string;
    label: ReactNode;
    value: number;
    text?: string;
    className?: string;
    href?: string;
}

/** Horizontal bars from one zero line. Each one has its value next to it. */
function Bars({ rows }: { rows: Bar[] }) {
    const longest = Math.max(1, ...rows.map((row) => row.value));
    return (
        <ul className="bars">
            {rows.map(({ key, label, value, text, className = "", href }) => {
                const content = <>
                    <span className="bar-label">{label}</span>
                    <span className={`bar ${className}`}><i style={{ width: `${(value / longest) * 100}%` }} /></span>
                    <span className="bar-value">{text ?? value}</span>
                </>;
                return <li key={key}>{href ? <a href={href}>{content}</a> : <div>{content}</div>}</li>;
            })}
        </ul>
    );
}

function Hosts({ hosts, isolated }: { hosts: string[]; isolated: string[] }) {
    const counts = new Map<string, number>();
    for (const host of hosts) counts.set(host, (counts.get(host) ?? 0) + 1);
    if (counts.size === 0) return <p className="quiet">The alerts are not available.</p>;
    const top = [...counts].sort(([a, x], [b, y]) => y - x || a.localeCompare(b)).slice(0, 5);
    return <Bars rows={top.map(([host, value]) => ({
        key: host,
        label: <><code>{shortHost(host)}</code>{isolated.includes(host) && <span className="badge contained">Isolated</span>}</>,
        value,
        href: `#/graph?name=${encodeURIComponent(host)}`,
    }))} />;
}

function Speed({ steps }: { steps?: { step: string; median_ms: number | null }[] }) {
    if (!steps) return <p className="quiet">The times are not available.</p>;
    const timed = ["triage", "investigation", "response"]
        .map((name) => steps.find((step) => step.step === name))
        .filter((step) => step?.median_ms != null) as { step: string; median_ms: number }[];
    if (timed.length === 0) return <p className="quiet">Times appear after the first investigation.</p>;
    return <>
        <Bars rows={timed.map(({ step, median_ms: value }) => ({ key: step, label: words(step), value, text: time(value) }))} />
        <p className="quiet small">Median time of each step that worked.</p>
    </>;
}
