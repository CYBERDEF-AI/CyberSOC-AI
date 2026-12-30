import { useEffect, useState } from "react";

import { CaseDetail } from "./pages/CaseDetail";
import { CaseList } from "./pages/CaseList";
import { GraphSearch } from "./pages/GraphSearch";

/** Pages live after the `#`, because `/cases/ID` without it is an API address. */
const GRAPH = "#/graph";

function caseFromHash(hash: string): string | null {
    const match = /^#\/cases\/([^/]+)$/.exec(hash);
    if (!match) return null;
    try {
        return decodeURIComponent(match[1]);
    } catch {
        return null; // a broken address shows the list
    }
}

function page(hash: string) {
    if (hash === GRAPH) return <GraphSearch />;
    const caseId = caseFromHash(hash);
    return caseId === null ? <CaseList /> : <CaseDetail key={caseId} caseId={caseId} />;
}

export function App() {
    const [hash, setHash] = useState(window.location.hash);
    useEffect(() => {
        const change = () => setHash(window.location.hash);
        window.addEventListener("hashchange", change);
        return () => window.removeEventListener("hashchange", change);
    }, []);
    return (
        <>
            <header className="top">
                <a href="#/">CyberSOC-AI</a>
                <span>The AI proposes. You decide.</span>
                <a className="page" href={GRAPH}>
                    Knowledge graph
                </a>
            </header>
            <main>{page(hash)}</main>
        </>
    );
}
