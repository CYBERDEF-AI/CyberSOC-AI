import { Eye, EyeOff } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";

import { ApiError, signIn } from "../api";
import { Logo } from "../components/Logo";

const REASONS = {
    out: "",
    ended: "Your session ended. Sign in to continue where you were.",
    offline: "The server does not answer. Trying again.",
};

export function SignIn({ reason, onSignedIn }: {
    reason: keyof typeof REASONS;
    onSignedIn: (username: string) => void;
}) {
    const [problem, setProblem] = useState("");
    const [busy, setBusy] = useState(false);
    const [shown, setShown] = useState(false);
    const password = useRef<HTMLInputElement>(null);
    useEffect(() => {
        document.title = "Sign in · CyberSOC-AI";
    }, []);

    async function submit(event: FormEvent<HTMLFormElement>) {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        setBusy(true);
        setProblem("");
        try {
            const session = await signIn(String(form.get("username")).trim(), String(form.get("password")));
            onSignedIn(session.username);
        } catch (error) {
            const wrong = error instanceof ApiError && error.status === 401;
            setProblem(wrong ? "Wrong username or password." : "The server could not sign you in. Try again.");
            setBusy(false);
            password.current?.select();
        }
    }

    const message = problem || REASONS[reason];
    return (
        <div className="sign-in">
            <section className="sign-in-story" aria-label="How a case is handled">
                <p className="brand"><Logo />CyberSOC-AI</p>
                <Path />
                <p className="sign-in-rule">Agents investigate.<br />Nothing runs until you approve it.</p>
            </section>
            <main>
                <form onSubmit={submit}>
                    <h1>Sign in</h1>
                    <p className="quiet">Aster Vale security operations</p>
                    {message && (
                        <p className={`notice ${problem ? "error" : "warning"}`} role="alert">{message}</p>
                    )}
                    <label>
                        Username
                        <input name="username" autoComplete="username" autoCapitalize="none" spellCheck={false}
                            maxLength={64} required autoFocus />
                    </label>
                    <div className="sign-in-password">
                        <label>
                            Password
                            <input ref={password} name="password" type={shown ? "text" : "password"}
                                autoComplete="current-password" maxLength={128} required />
                        </label>
                        <button type="button" className="icon" aria-label={shown ? "Hide password" : "Show password"}
                            onClick={() => setShown(!shown)}>
                            {shown ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
                        </button>
                    </div>
                    <button className="primary" disabled={busy}>{busy ? "Signing in" : "Sign in"}</button>
                </form>
            </main>
        </div>
    );
}

/** The logo, drawn large, is the path of a case. Its center is the approval, where the line stops. */
function Path() {
    return (
        <svg className="case-path" viewBox="-10 30 580 500" role="img"
            aria-label="A case goes through triage, investigation and response. It stops at the approval, before the execution.">
            <path className="frame" d="M90 280L280 90L470 280L280 470Z M90 280H280 M280 90V280" />
            <path className="gap" d="M280 306V456" />
            <path className="way" pathLength={1} d="M90 280L280 90L470 280H280" />
            <circle className="stop" cx="90" cy="280" r="7" />
            <circle className="stop" cx="280" cy="90" r="7" />
            <circle className="stop" cx="470" cy="280" r="7" />
            <circle className="gate" cx="280" cy="280" r="25" />
            <circle className="gate-core" cx="280" cy="280" r="13" />
            <circle className="next" cx="280" cy="470" r="8" />
            <text x="70" y="286" textAnchor="end">Triage</text>
            <text x="280" y="64" textAnchor="middle">Investigation</text>
            <text x="490" y="286">Response</text>
            <text className="here" x="318" y="262">Approval</text>
            <text className="later" x="280" y="510" textAnchor="middle">Execution</text>
        </svg>
    );
}
