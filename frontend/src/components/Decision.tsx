import { Check, X } from "lucide-react";
import { useState } from "react";

import type { Choice, ProposedAction } from "../api";
import { ACTIONS, exact } from "../text";
import { useDialog } from "../useDialog";

interface Props {
    caseId: string;
    proposed: ProposedAction;
    warnings: string[];
    /** Sends the decision and reloads the case. It never rejects. */
    send: (choice: Choice, comment: string) => Promise<void>;
}

/** Approve and Reject have the same weight, because the model can be wrong. */
export function Decision({ caseId, proposed, warnings, send }: Props) {
    const [comment, setComment] = useState("");
    const [choice, setChoice] = useState<Choice | null>(null);
    const [sending, setSending] = useState(false);

    async function confirm(confirmed: Choice) {
        setSending(true);
        await send(confirmed, comment);
        setSending(false);
        setChoice(null);
        setComment("");
    }

    return (
        <section className="decision" aria-labelledby="decision">
            <h2 id="decision" className="visually-hidden">Your decision</h2>
            {warnings.length > 0 && (
                <div className="notice warning">
                    <strong>Check before you decide</strong>
                    <ul>
                        {warnings.map((text, index) => (
                            <li key={index}>{text}</li>
                        ))}
                    </ul>
                </div>
            )}
            <label>
                Comment (optional)
                <textarea
                    rows={1}
                    value={comment}
                    disabled={sending}
                    onChange={(event) => setComment(event.target.value)}
                />
            </label>
            <div className="choices">
                <button className="approve" disabled={sending} onClick={() => setChoice("approve")}>
                    <Check size={16} aria-hidden="true" /> Approve
                </button>
                <button className="reject" disabled={sending} onClick={() => setChoice("reject")}>
                    <X size={16} aria-hidden="true" /> Reject
                </button>
            </div>
            <p className="quiet small">No warning does not mean the answer is safe.</p>
            {choice && (
                <Confirm
                    caseId={caseId}
                    proposed={proposed}
                    choice={choice}
                    sending={sending}
                    cancel={() => setChoice(null)}
                    confirm={() => void confirm(choice)}
                />
            )}
        </section>
    );
}

function Confirm({ caseId, proposed, choice, sending, cancel, confirm }: {
    caseId: string;
    proposed: ProposedAction;
    choice: Choice;
    sending: boolean;
    cancel: () => void;
    confirm: () => void;
}) {
    const dialog = useDialog();
    return (
        <dialog
            ref={dialog}
            aria-labelledby="question"
            onCancel={(event) => {
                event.preventDefault(); // Escape
                if (!sending) cancel();
            }}
        >
            <h2 id="question">
                {choice === "approve" ? "Approve this action?" : "Reject this action?"}
            </h2>
            <dl className="exact">
                <dt>Action</dt>
                <dd>
                    {Object.hasOwn(ACTIONS, proposed.action) && <>{ACTIONS[proposed.action].label} </>}
                    <code>{exact(proposed.action)}</code>
                </dd>
                <dt>Target</dt>
                <dd>
                    <code className="target">{exact(proposed.target)}</code>
                </dd>
                <dt>Case</dt>
                <dd>{caseId}</dd>
            </dl>
            <p>
                {choice === "approve"
                    ? "The action runs immediately. It cannot be undone from this console."
                    : "Nothing is executed, and the case is closed. This cannot be undone."}
            </p>
            <div className="buttons end">
                <button autoFocus disabled={sending} onClick={cancel}>
                    Cancel
                </button>
                <button className={choice} disabled={sending} onClick={confirm}>
                    {sending ? "Sending…" : `Yes, ${choice}`}
                </button>
            </div>
        </dialog>
    );
}
