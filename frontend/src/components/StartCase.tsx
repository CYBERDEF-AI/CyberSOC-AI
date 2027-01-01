import { useState } from "react";

import { listAlerts, loadError, startCase, startError } from "../api";
import { useCases } from "../cases";
import { casePage } from "../navigation";
import { useDialog } from "../useDialog";
import { useLoad } from "../useLoad";
import { Severity, TestLabel } from "./Badge";

/** A button that opens the list of alerts. After a start, the page of the new case opens. */
export function StartCase() {
    const [open, setOpen] = useState(false);
    return (
        <>
            <button className="start" onClick={() => setOpen(true)}>
                Start case
            </button>
            {open && <Alerts close={() => setOpen(false)} />}
        </>
    );
}

function Alerts({ close }: { close: () => void }) {
    const { data, error, reload } = useLoad(listAlerts);
    const cases = useCases();
    const [starting, setStarting] = useState<string | null>(null);
    const [problem, setProblem] = useState<string | null>(null);
    const [search, setSearch] = useState("");
    const alerts = data?.filter((item) => [item.title, item.host, item.alert_id].some((value) =>
        value.toLowerCase().includes(search.trim().toLowerCase()),
    ));
    const dialog = useDialog();

    async function start(alertId: string) {
        setStarting(alertId);
        setProblem(null);
        try {
            const started = await startCase(alertId);
            window.location.hash = casePage(started.case_id);
            void cases.reload();
        } catch (failure) {
            setProblem(startError(failure));
            await reload();
        }
        setStarting(null);
    }

    return (
        <dialog
            ref={dialog}
            className="wide drawer"
            aria-labelledby="start"
            onCancel={(event) => {
                event.preventDefault(); // Escape
                if (!starting) close();
            }}
        >
            <h2 id="start">Start a case</h2>
            <p className="quiet">Choose an alert to investigate. No action runs without your approval.</p>
            {(problem || error !== undefined) && (
                <p className="notice error" role="alert">
                    {problem ?? loadError(error)}
                </p>
            )}
            {!data && error === undefined && <p className="quiet">Loading…</p>}
            <label>
                Search alerts
                <input type="search" placeholder="Title, host or ID" value={search} onChange={(event) => setSearch(event.target.value)} />
            </label>
            {alerts?.length === 0 && <p className="quiet">No alerts match your search.</p>}
            <ul className="alerts">
                {alerts?.map((alert) => (
                    <li key={alert.alert_id}>
                        <div>
                            <strong>{alert.title}</strong>
                            <div className="alert-line">
                                <Severity value={alert.severity} />
                                <code>{alert.host}</code>
                                <code>{alert.alert_id}</code>
                                <TestLabel source={alert.source} />
                            </div>
                        </div>
                        {alert.can_start ? (
                            <button
                                aria-label={`Start ${alert.alert_id}`}
                                disabled={starting !== null}
                                onClick={() => void start(alert.alert_id)}
                            >
                                {starting === alert.alert_id ? "Starting…" : "Start"}
                            </button>
                        ) : (
                            <span className="quiet">Already started</span>
                        )}
                    </li>
                ))}
            </ul>
            <div className="buttons end">
                <button autoFocus disabled={starting !== null} onClick={close}>
                    Close
                </button>
            </div>
        </dialog>
    );
}
