import { useEffect, useRef, useState } from "react";

import { listAlerts, loadError, startCase, startError } from "../api";
import { useLoad } from "../useLoad";
import { FakeLabel, Severity } from "./Badge";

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
    const [starting, setStarting] = useState<string | null>(null);
    const [problem, setProblem] = useState<string | null>(null);
    const dialog = useRef<HTMLDialogElement>(null);

    useEffect(() => dialog.current?.showModal(), []);

    async function start(alertId: string) {
        setStarting(alertId);
        setProblem(null);
        try {
            const started = await startCase(alertId);
            window.location.hash = `#/cases/${encodeURIComponent(started.case_id)}`;
        } catch (failure) {
            setProblem(startError(failure));
            await reload();
        }
        setStarting(null);
    }

    return (
        <dialog
            ref={dialog}
            className="wide"
            aria-labelledby="start"
            onCancel={(event) => {
                event.preventDefault(); // Escape
                if (!starting) close();
            }}
        >
            <h2 id="start">Start a case</h2>
            <p className="quiet">
                The agents read the alert and propose one action. Nothing is executed before you
                approve it. Cases run one at a time.
            </p>
            {(problem || error !== undefined) && (
                <p className="notice error" role="alert">
                    {problem ?? loadError(error)}
                </p>
            )}
            {!data && error === undefined && <p className="quiet">Loading…</p>}
            <ul className="alerts">
                {data?.map((alert) => (
                    <li key={alert.alert_id}>
                        <div>
                            <strong>{alert.title}</strong>
                            <div className="quiet">
                                {alert.alert_id} · {alert.host}
                            </div>
                            <Severity value={alert.severity} /> <FakeLabel source={alert.source} />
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
            <div className="buttons">
                <button autoFocus disabled={starting !== null} onClick={close}>
                    Close
                </button>
            </div>
        </dialog>
    );
}
