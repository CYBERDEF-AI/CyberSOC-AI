import { useEffect, useState } from "react";

import { CaseDetail } from "./pages/CaseDetail";
import { CaseList } from "./pages/CaseList";

/** Pages live after the `#`, because `/cases/ID` without it is an API address. */
function caseFromHash(): string | null {
    const match = /^#\/cases\/([^/]+)$/.exec(window.location.hash);
    if (!match) return null;
    try {
        return decodeURIComponent(match[1]);
    } catch {
        return null; // a broken address shows the list
    }
}

export function App() {
    const [caseId, setCaseId] = useState(caseFromHash);
    useEffect(() => {
        const change = () => setCaseId(caseFromHash());
        window.addEventListener("hashchange", change);
        return () => window.removeEventListener("hashchange", change);
    }, []);
    return (
        <>
            <header className="top">
                <a href="#/">CyberSOC-AI</a>
                <span>The AI proposes. You decide.</span>
            </header>
            <main>{caseId === null ? <CaseList /> : <CaseDetail key={caseId} caseId={caseId} />}</main>
        </>
    );
}
