import { useCallback, useState } from "react";

import { getActivity, loadError } from "../api";
import { Loading } from "../components/Loading";
import { casePage } from "../navigation";
import { exact, known, outcomeLabel, utc } from "../text";
import { useLoad } from "../useLoad";

export const EVENTS: Record<string, string> = {
    started: "Investigation started",
    waiting: "Waiting for approval",
    not_ready: "Model not ready",
    interrupted: "Investigation interrupted",
    blocked: "Approval blocked",
    decision: "Analyst decision",
    result: "Action result",
};

export function ActivityLog() {
    const [kind, setKind] = useState("");
    const [text, setText] = useState("");
    const [caseId, setCaseId] = useState("");
    const [cursors, setCursors] = useState<string[]>([]);
    const before = cursors.at(-1);
    const load = useCallback(() => {
        const params = new URLSearchParams();
        if (kind) params.set("kind", kind);
        if (caseId) params.set("case", caseId);
        if (before) params.set("before", before);
        return getActivity(params);
    }, [kind, caseId, before]);
    // The first page follows what happens now. An older page does not move.
    const { data, error } = useLoad(load, () => !before, 10_000);
    return <>
        <header className="page-heading">
            <div>
                <h1>Activity log</h1>
                <p className="quiet">Every investigation, decision and action, with its time.</p>
            </div>
        </header>
        {error !== undefined && <p role="alert" className="notice error">{loadError(error)}</p>}
        <div className="panel">
            <form className="toolbar" onSubmit={(event) => {
                event.preventDefault();
                setCursors([]);
                setCaseId(text.trim());
            }}>
                <input aria-label="Search case ID" type="search" maxLength={120} placeholder="Case ID"
                    value={text} onChange={(event) => setText(event.target.value)} />
                <select aria-label="Event type" value={kind} onChange={(event) => {
                    setCursors([]);
                    setKind(event.target.value);
                }}>
                    <option value="">All events</option>
                    {Object.entries(EVENTS).map(([value, title]) => <option key={value} value={value}>{title}</option>)}
                </select>
                <button>Search</button>
            </form>
            {!data && error === undefined && <Loading label="Loading the activity…" />}
            {data && (data.events.length ? <div className="table"><table aria-label="Activity">
                <thead><tr><th>Time</th><th>Event</th><th>Outcome</th><th>Case</th></tr></thead>
                <tbody>{data.events.map((entry) => <tr key={entry.event_id}>
                    <td className="time">{utc(entry.at, true)}</td>
                    <td>{known(EVENTS, entry.kind)}</td>
                    <td>{entry.outcome && <span className={`outcome-text ${entry.outcome}`}>{outcomeLabel(entry.outcome)}</span>}</td>
                    <td><a href={casePage(entry.case_id)}>{exact(entry.case_id)}</a></td>
                </tr>)}</tbody>
            </table></div> : <div className="empty"><p>No recorded events match these filters.</p></div>)}
            {(before || data?.next_cursor) && <div className="pager">
                <button disabled={!before} onClick={() => setCursors(cursors.slice(0, -1))}>Newer</button>
                <button disabled={!data?.next_cursor} onClick={() => {
                    if (data?.next_cursor) setCursors([...cursors, data.next_cursor]);
                }}>Older</button>
            </div>}
        </div>
        <p className="quiet small">Older cases can have fewer events.</p>
    </>;
}
