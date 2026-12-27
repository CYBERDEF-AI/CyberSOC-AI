import { words } from "../text";

const STATUSES = ["running", "waiting", "executed", "rejected", "refused", "failed"];
const SEVERITIES = ["low", "medium", "high", "critical"];

/** The color is extra: the text always says the same. An unknown value is shown as it is. */
function Badge({ kind, value, known }: { kind: string; value: string; known: string[] }) {
    const found = known.includes(value);
    return (
        <span className={`badge ${found ? `${kind}-${value}` : "unknown"}`}>
            {found ? words(value) : value}
        </span>
    );
}

export const Status = ({ value }: { value: string }) => (
    <Badge kind="status" value={value} known={STATUSES} />
);

export const Severity = ({ value }: { value: string }) => (
    <Badge kind="severity" value={value} known={SEVERITIES} />
);

export const NotSearchedLabel = ({ show }: { show: boolean }) =>
    show ? <span className="badge not-searched">NOT SEARCHED</span> : null;

export const ActionExecutedLabel = ({ show }: { show: boolean }) =>
    show ? <span className="badge action-executed">ACTION EXECUTED</span> : null;

export const FakeLabel = ({ source }: { source: string }) =>
    source === "fake" ? <span className="badge fake">FAKE DATA</span> : null;
