import { LogOut, Menu } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { CasesProvider, useCases } from "./cases";
import { Logo } from "./components/Logo";
import { ActivityLog } from "./pages/ActivityLog";
import { AlertQueue } from "./pages/AlertQueue";
import { CaseDetail } from "./pages/CaseDetail";
import { CaseList } from "./pages/CaseList";
import { GraphSearch } from "./pages/GraphSearch";
import { Monitoring } from "./pages/Monitoring";
import { Overview } from "./pages/Overview";
import { Response } from "./pages/Response";
import { useAccount } from "./session";

const PAGES = [
    { href: "#/overview", label: "Overview", page: <Overview /> },
    { href: "#/", label: "Alerts", page: <AlertQueue /> },
    { href: "#/cases", label: "Cases", page: <CaseList /> },
    { href: "#/response", label: "Response", page: <Response /> },
    { href: "#/graph", label: "Knowledge graph", page: <GraphSearch /> },
    { href: "#/monitoring", label: "AI monitoring", page: <Monitoring /> },
    { href: "#/activity", label: "Activity log", page: <ActivityLog /> },
];

/** The id of the case in the address. A broken address has none, so the list is shown. */
function caseIn(path: string): string | null {
    const match = /^#\/cases\/([^/]+)$/.exec(path);
    try {
        return match && decodeURIComponent(match[1]);
    } catch {
        return null;
    }
}

export function App() {
    return <CasesProvider><Console /></CasesProvider>;
}

function Console() {
    const [hash, setHash] = useState(window.location.hash);
    const [menu, setMenu] = useState(false);
    const main = useRef<HTMLElement>(null);
    useEffect(() => {
        const change = () => {
            setHash(window.location.hash);
            setMenu(false);
            window.scrollTo?.(0, 0);
            main.current?.focus({ preventScroll: true }); // so that a screen reader starts at the new page
        };
        window.addEventListener("hashchange", change);
        return () => window.removeEventListener("hashchange", change);
    }, []);

    const path = hash.split("?")[0] || "#/";
    const caseId = caseIn(path);
    const current = path.startsWith("#/cases/")
        ? PAGES.find((item) => item.href === "#/cases")!
        : PAGES.find((item) => item.href === path) ?? PAGES.find((item) => item.href === "#/")!;

    const account = useAccount();
    const cases = useCases();
    const waiting = cases.data?.filter((item) => item.status === "waiting").length ?? 0;
    useEffect(() => {
        document.title = `${waiting ? `(${waiting}) ` : ""}${caseId ?? current.label} · CyberSOC-AI`;
    }, [waiting, caseId, current.label]);

    return (
        <>
            <a className="skip-link" href="#workspace" onClick={(event) => {
                event.preventDefault();
                main.current?.focus();
            }}>Skip to content</a>
            <header className={`top ${menu ? "open" : ""}`}>
                <a className="brand" href="#/" aria-label="CyberSOC-AI home">
                    <Logo />
                    CyberSOC-AI
                </a>
                <nav id="pages" aria-label="Workspace">
                    {PAGES.map(({ href, label }) => (
                        <a key={href} href={href} aria-current={href === current.href ? "page" : undefined}>
                            {label}
                            {href === "#/response" && waiting > 0 && (
                                <span className="count">{waiting}<span className="visually-hidden"> awaiting approval</span></span>
                            )}
                        </a>
                    ))}
                </nav>
                <p className={`connection ${cases.error !== undefined ? "lost" : ""}`}>
                    {cases.error !== undefined ? "Connection lost" : "Aster Vale"}
                </p>
                {account && (
                    <div className="account">
                        <span>{account.username}</span>
                        {account.leave && (
                            <button className="icon" aria-label="Sign out" title="Sign out" onClick={account.leave}>
                                <LogOut size={16} aria-hidden="true" />
                            </button>
                        )}
                    </div>
                )}
                <button className="icon menu-toggle" aria-label="Toggle navigation" aria-expanded={menu}
                    aria-controls="pages" onClick={() => setMenu(!menu)}>
                    <Menu size={18} aria-hidden="true" />
                </button>
            </header>
            <main id="workspace" ref={main} tabIndex={-1}>
                <div className="page" key={hash}>
                    {caseId ? <CaseDetail key={caseId} caseId={caseId} /> : current.page}
                </div>
            </main>
        </>
    );
}
