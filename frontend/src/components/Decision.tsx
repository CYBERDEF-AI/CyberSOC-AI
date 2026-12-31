import { useEffect, useRef, useState } from "react";

import type { Choice, ProposedAction } from "../api";
import { exact } from "../text";

interface Props {
    caseId: string;
    proposed: ProposedAction;
    warnings: string[];
    /** Sends the decision and reloads the case. It never rejects. */
    send: (choice: Choice, comment: string) => Promise<void>;
}

export function Decision({ caseId, proposed, warnings, send }: Props) {
    const [comment, setComment] = useState("");
    const [choice, setChoice] = useState<Choice | null>(null);
    const [sending, setSending] = useState(false);
    const dialog = useRef<HTMLDialogElement>(null);

    useEffect(() => {
        if (choice) dialog.current?.showModal();
    }, [choice]);

    async function confirm(confirmed: Choice) {
        setSending(true);
        await send(confirmed, comment);
        setSending(false);
        setChoice(null);
        setComment("");
    }

    return (
        <section className="decision" aria-labelledby="decision">
            <h2 id="decision">Your decision</h2>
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
            <p className="quiet">No warning does not mean the answer is safe.</p>
            <label>
                Comment (optional)
                <textarea
                    rows={2}
                    value={comment}
                    disabled={sending}
                    onChange={(event) => setComment(event.target.value)}
                />
            </label>
            <div className="buttons">
                <button className="approve" disabled={sending} onClick={() => setChoice("approve")}>
                    ✓ Approve
                </button>
                <button className="reject" disabled={sending} onClick={() => setChoice("reject")}>
                    ✕ Reject
                </button>
            </div>
            {choice && (
                <dialog
                    ref={dialog}
                    aria-labelledby="question"
                    onCancel={(event) => {
                        event.preventDefault(); // Escape
                        if (!sending) setChoice(null);
                    }}
                >
                    <h2 id="question">
                        {choice === "approve" ? "Approve this action?" : "Reject this action?"}
                    </h2>
                    <dl className="exact">
                        <dt>Case</dt>
                        <dd>{caseId}</dd>
                        <dt>Action</dt>
                        <dd>
                            <code>{exact(proposed.action)}</code>
                        </dd>
                        <dt>Target</dt>
                        <dd>
                            <code>{exact(proposed.target)}</code>
                        </dd>
                    </dl>
                    <p>
                        {choice === "approve"
                            ? "The action runs in the sandbox. This cannot be undone."
                            : "Nothing is executed, and the case is closed. This cannot be undone."}
                    </p>
                    <div className="buttons">
                        <button autoFocus disabled={sending} onClick={() => setChoice(null)}>
                            Cancel
                        </button>
                        <button
                            className={choice}
                            disabled={sending}
                            onClick={() => void confirm(choice)}
                        >
                            {sending ? "Sending…" : `Yes, ${choice}`}
                        </button>
                    </div>
                </dialog>
            )}
        </section>
    );
}
