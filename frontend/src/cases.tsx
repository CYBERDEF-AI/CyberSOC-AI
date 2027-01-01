import { createContext, type ReactNode, useContext } from "react";

import { type CaseSummary, listCases } from "./api";
import { type Load, useLoad } from "./useLoad";

const Cases = createContext<Load<CaseSummary[]> | null>(null);
const always = () => true;

/** One list of cases for the whole console, so that every page and the header agree. */
export function CasesProvider({ children }: { children: ReactNode }) {
    return <Cases value={useLoad(listCases, always, 10_000)}>{children}</Cases>;
}

export function useCases() {
    const cases = useContext(Cases);
    if (!cases) throw new Error("useCases needs a CasesProvider");
    return cases;
}

/** The newest case of an alert. A repeated case has the id of the alert and a number. */
export function caseOf(alertId: string, cases: CaseSummary[] | undefined) {
    return cases?.find(({ case_id: id }) =>
        id === alertId || (id.startsWith(`${alertId}-`) && /^\d+$/.test(id.slice(alertId.length + 1))));
}
