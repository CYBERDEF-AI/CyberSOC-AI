import type { CaseDetail, Controls } from "../api";
import { ACTIONS, CONTROLS, actionLabel, exact, outcomeLabel, utc } from "../text";

/** The target that the executor used. It can differ from the proposal, such as a shorter IP. */
export function executedTarget(item: CaseDetail): string | null {
    const action = item.proposed_action;
    if (!action || item.execution_result?.status !== "executed") return null;
    const { detail } = item.execution_result;
    return detail.startsWith(`${action.action} `) ? detail.slice(action.action.length + 1) : action.target;
}

const TITLES: Record<string, string> = {
    rejected: "Nothing was executed",
    refused: "A safety check stopped this action",
};

/** What happened after the decision, and if the change is really in place. */
export function Outcome({ item, controls, checking, fresh }: {
    item: CaseDetail;
    controls?: Controls;
    checking: boolean;
    fresh: boolean; // the decision was taken on this page just now
}) {
    const { execution_result: result, decided, proposed_action: proposed } = item;
    if (!result) return null;
    const target = executedTarget(item);
    const known = proposed && Object.hasOwn(ACTIONS, proposed.action) ? ACTIONS[proposed.action] : null;
    const executed = result.status === "executed";
    const title = executed
        ? known && target ? known.done(exact(target)) : "The action was executed"
        : Object.hasOwn(TITLES, result.status) ? TITLES[result.status] : exact(result.status);
    return (
        <section className={`outcome ${executed ? "executed" : "stopped"} ${fresh ? "fresh" : ""}`} aria-labelledby="result">
            <h2 id="result">Result</h2>
            <p className="outcome-title">
                <svg width="30" height="30" viewBox="0 0 30 30" aria-hidden="true">
                    <circle cx="15" cy="15" r="13.5" />
                    <path pathLength="1" d={executed ? "M9 15.5L13.2 19.7L21.5 11" : "M10 15H20"} />
                </svg>
                {title}
            </p>
            {executed && known && target && (
                <Check listed={controls?.[known.list]?.includes(target)} checking={checking}
                    list={CONTROLS[known.list].many} />
            )}
            {result.status === "refused" && (
                <p>Nothing was changed, and this case is closed. To try again, start the alert again.</p>
            )}
            <dl className="facts">
                <dt>{executed ? "Action" : "Proposed"}</dt>
                <dd>{proposed ? <>{actionLabel(proposed.action)} <code>{exact(proposed.target)}</code></> : "Not recorded"}</dd>
                {result.status === "refused" && <><dt>Reason</dt><dd>{result.detail}</dd></>}
                {result.executed_at && <><dt>Executed</dt><dd>{utc(result.executed_at, true)}</dd></>}
                {decided ? (
                    <>
                        <dt>Decision</dt>
                        <dd>{outcomeLabel(decided.decision)}</dd>
                        <dt>Decided by</dt>
                        <dd>{decided.decided_by}</dd>
                        {decided.comment && <><dt>Comment</dt><dd>{decided.comment}</dd></>}
                    </>
                ) : (
                    <>
                        <dt>Decision</dt>
                        <dd>The record of the decision cannot be read.</dd>
                    </>
                )}
            </dl>
            {executed && target && (
                <a className="button" href={`#/response?target=${encodeURIComponent(target)}`}>
                    See all active controls
                </a>
            )}
        </section>
    );
}

/** Reads the list of active controls again, and does not trust the answer of the action alone. */
function Check({ listed, checking, list }: { listed?: boolean; checking: boolean; list: string }) {
    if (listed) return <p className="verified">Verified: it is now in the list of {list}.</p>;
    if (listed === undefined && checking) return <p className="verified pending">Checking the list of {list}…</p>;
    return (
        <p className="verified missing">
            {listed === undefined
                ? `The list of ${list} is not available, so this is not verified yet.`
                : `Not verified: it is not in the list of ${list}. Check the activity log.`}
        </p>
    );
}
