/** The four requests of our API. The types follow `src/cybersoc/api/models.py`. */

export interface ProposedAction {
    action: string;
    target: string;
    reason: string;
}

export interface ExecutionResult {
    case_id: string;
    status: string;
    detail: string;
    executed_at: string | null;
}

export interface CaseSummary {
    case_id: string;
    source: string;
    title: string;
    host: string;
    detected_at: string;
    severity: string;
    status: string; // any text: the real workflow will add statuses
}

export interface CaseDetail {
    case_id: string;
    source: string;
    status: string;
    input: {
        alert: {
            title: string;
            category: string;
            initial_severity: string;
            host: string;
            source: string;
            detected_at: string;
            observation: string;
        };
        assessment_at: string;
        initial_evidence: {
            source: string;
            observed_at: string;
            available_at: string;
            observation: string;
        }[];
    };
    findings: {
        source: string;
        summary: string;
        refs: { dataset: string; dataset_version: string; record_id: string }[];
    }[];
    // A case that is still running, or that failed, may not have these two.
    verdict: {
        classification: string;
        severity: string | null;
        confidence: string;
        explanation: string;
        limitations: string[];
    } | null;
    proposed_action: ProposedAction | null;
    execution_result: ExecutionResult | null;
}

export type Sandbox = Record<string, string[]>;
export type Choice = "approve" | "reject";

/** An answer that is not a success. Status 0 means that no answer arrived. */
export class ApiError extends Error {
    constructor(readonly status: number) {
        super(`HTTP ${status}`);
    }
}

async function request<T>(path: string, options: RequestInit): Promise<T> {
    let response: Response;
    try {
        response = await fetch(path, { cache: "no-store", ...options });
        if (response.ok) return (await response.json()) as T;
    } catch {
        throw new ApiError(0);
    }
    throw new ApiError(response.status);
}

const get = <T>(path: string) => request<T>(path, { signal: AbortSignal.timeout(15_000) });

export const listCases = () => get<CaseSummary[]>("/cases");
export const getCase = (id: string) => get<CaseDetail>(`/cases/${encodeURIComponent(id)}`);
export const getSandbox = () => get<Sandbox>("/sandbox");

/** Sends the action and target that the user saw. The API takes the user from the login. */
export const decide = (id: string, proposed: ProposedAction, decision: Choice, comment: string) =>
    request<ExecutionResult>(`/cases/${encodeURIComponent(id)}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            action: proposed.action,
            target: proposed.target,
            decision,
            comment: comment.trim() || null,
        }),
    });

const COMMON: Record<number, string> = {
    401: "You are not logged in. Reload the page to log in.",
    403: "Refused: this page is not open from the allowed address.",
    404: "This case does not exist.",
};

export function loadError(error: unknown): string {
    const status = error instanceof ApiError ? error.status : 0;
    return COMMON[status] ?? "Not available. Try again in a moment.";
}

export function decisionError(error: unknown): string {
    const status = error instanceof ApiError ? error.status : 0;
    if (status === 409) return "This case already has a final result. Nothing was changed now.";
    if (status === 422) return "The API did not accept this request. Nothing was executed.";
    return COMMON[status] ?? "The result is unknown. Check the case below before trying again.";
}
