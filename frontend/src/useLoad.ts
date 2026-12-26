import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError } from "./api";

export const RELOAD_MS = 3000;

const never = () => false;

/**
 * Loads once, and again every few seconds while `repeat` says so. After a failed reload the last
 * data stays, next to the error. `load` must keep its identity between renders.
 */
export function useLoad<T>(load: () => Promise<T>, repeat: (data: T) => boolean = never) {
    const [state, setState] = useState<{ data?: T; error?: unknown; loads: number }>({ loads: 0 });
    const newest = useRef(0); // an old answer must not replace a newer one

    const reload = useCallback(async () => {
        const mine = ++newest.current;
        try {
            const data = await load();
            if (mine === newest.current) setState((old) => ({ data, loads: old.loads + 1 }));
        } catch (error) {
            if (mine === newest.current)
                setState((old) => ({ data: old.data, error, loads: old.loads + 1 }));
        }
    }, [load]);

    useEffect(() => {
        void reload();
        return () => {
            newest.current++;
        };
    }, [reload]);

    const { data, error, loads } = state;
    const loggedOut = error instanceof ApiError && error.status === 401;
    const again = data !== undefined && !loggedOut && repeat(data);
    useEffect(() => {
        if (!again) return;
        const timer = setTimeout(() => void reload(), RELOAD_MS);
        return () => clearTimeout(timer);
    }, [again, loads, reload]);

    return { data, error, reload };
}
