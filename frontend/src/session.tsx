import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

import { ApiError, getSession, SIGNED_OUT, signOut, TOKEN } from "./api";
import { SignIn } from "./pages/SignIn";

interface Account {
    username: string;
    /** Missing when the server runs without a login. */
    leave?: () => void;
}

const AccountContext = createContext<Account | null>(null);
export const useAccount = () => useContext(AccountContext);

const RETRY_MS = 3_000;
type State = "checking" | "out" | "ended" | "offline" | { username: string };

/** Shows the console to a signed-in analyst, and the sign-in page to anyone else. */
export function Gate({ children }: { children: ReactNode }) {
    const [state, setState] = useState<State>("checking");
    const check = useCallback(async () => {
        try {
            setState({ username: (await getSession()).username });
        } catch (error) {
            const out = error instanceof ApiError && error.status === 401;
            setState((old) => (!out ? "offline" : old === "ended" ? old : "out"));
        }
    }, []);

    useEffect(() => {
        void check();
        // The address stays the same, so the analyst returns to the same case after the sign-in.
        const ended = () => setState((old) => (typeof old === "object" ? "ended" : old));
        const otherTab = (event: StorageEvent) => event.key === TOKEN && void check();
        window.addEventListener(SIGNED_OUT, ended);
        window.addEventListener("storage", otherTab);
        return () => {
            window.removeEventListener(SIGNED_OUT, ended);
            window.removeEventListener("storage", otherTab);
        };
    }, [check]);

    useEffect(() => {
        if (state !== "offline") return;
        const timer = setInterval(check, RETRY_MS);
        return () => clearInterval(timer);
    }, [state, check]);

    if (state === "checking") return null;
    if (typeof state === "string")
        return <SignIn reason={state} onSignedIn={(username) => setState({ username })} />;
    const leave = localStorage.getItem(TOKEN)
        ? () => {
              setState("out");
              void signOut();
          }
        : undefined;
    return <AccountContext value={{ username: state.username, leave }}>{children}</AccountContext>;
}
