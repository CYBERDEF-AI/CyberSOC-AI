import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError } from "./api";

export const RELOAD_MS = 3000;

const never = () => false;

export interface Load<T> {
    data?: T;
    error?: unknown;
    reload: () => Promise<void>;
    updated?: number;
}

/**
 * Loads once, and again every few seconds while `repeat` says so. After a failed reload the last
 * data stays, next to the error. `load` must keep its identity between renders.
 */
export function useLoad<T>(load: () => Promise<T>, repeat: (data: T) => boolean = never, interval = RELOAD_MS): Load<T> {
    const [state, setState] = useState<{ data?: T; error?: unknown; loads: number; updated?: number }>({ loads: 0 });
    const newest = useRef(0); // an old answer must not replace a newer one

    const reload = useCallback(async () => {
        const mine = ++newest.current;
        try {
            const data = await load();
            if (mine === newest.current) setState((old) => ({ data, updated: Date.now(), loads: old.loads + 1 }));
        } catch (error) {
            if (mine === newest.current)
                setState((old) => ({ ...old, error, loads: old.loads + 1 }));
        }
    }, [load]);

    useEffect(() => {
        void reload();
        return () => {
            newest.current++;
        };
    }, [reload]);

    const { data, error, loads, updated } = state;
    const loggedOut = error instanceof ApiError && error.status === 401;
    const again = data !== undefined && !loggedOut && repeat(data);
    useEffect(() => {
        if (!again) return;
        const schedule = () => {
            if (document.visibilityState !== "hidden") return setTimeout(() => void reload(), interval);
        };
        let timer = schedule();
        const visibility = () => {
            clearTimeout(timer);
            timer = schedule();
        };
        document.addEventListener("visibilitychange", visibility);
        return () => {
            clearTimeout(timer);
            document.removeEventListener("visibilitychange", visibility);
        };
    }, [again, loads, reload, interval]);

    return { data, error, reload, updated };
}
