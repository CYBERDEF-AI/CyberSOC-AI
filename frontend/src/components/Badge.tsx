import { words } from "../text";

export const STATUS_LABELS: Record<string, string> = {
    running: "Investigating",
    waiting: "Awaiting approval",
    executed: "Executed",
    rejected: "Rejected",
    refused: "Action refused",
    failed: "Investigation failed",
};
export const SEVERITIES = ["critical", "high", "medium", "low"];

/** The color is extra: the text always says the same. An unknown value is shown as it is. */
export const Status = ({ value }: { value: string }) =>
    Object.hasOwn(STATUS_LABELS, value)
        ? <span className={`badge status-${value}`}>{STATUS_LABELS[value]}</span>
        : <span className="badge unknown">{value}</span>;

/** Four bars, filled up to the level, so that the level can be read without its color. */
export function Severity({ value }: { value: string }) {
    const level = SEVERITIES.length - SEVERITIES.indexOf(value);
    if (level > SEVERITIES.length) return <span className="badge unknown">{value}</span>;
    return (
        <span className={`severity severity-${value}`}>
            <svg width="14" height="12" viewBox="0 0 14 12" aria-hidden="true">
                {[1, 2, 3, 4].map((bar) => (
                    <rect key={bar} x={(bar - 1) * 3.7} y={12 - bar * 3} width="2.6" height={bar * 3}
                        rx="0.6" className={bar <= level ? "on" : undefined} />
                ))}
            </svg>
            {words(value)}
        </span>
    );
}

export const NotSearchedLabel = ({ show }: { show: boolean }) =>
    show ? <span className="badge not-searched">Not searched</span> : null;

export const ActionExecutedLabel = ({ show }: { show: boolean }) =>
    show ? <span className="badge action-executed">Action executed</span> : null;

/** Only the developer mode of the server has test data. Real cases never show this. */
export const TestLabel = ({ source }: { source: string }) =>
    source === "fake" ? <span className="badge test-data">Test data</span> : null;
