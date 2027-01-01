import { useEffect, useState } from "react";

/** The current time, once a second while `running`. */
export function useNow(running: boolean) {
    const [now, setNow] = useState(Date.now);
    useEffect(() => {
        if (!running) return;
        setNow(Date.now());
        const timer = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(timer);
    }, [running]);
    return now;
}
