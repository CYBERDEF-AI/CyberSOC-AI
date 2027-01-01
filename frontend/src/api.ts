/** The requests of our API. The types follow `src/cybersoc/api/models.py`. */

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
    // The next four are missing if even the alert of a damaged case cannot be read.
    title: string | null;
    host: string | null;
    detected_at: string | null;
    severity: string | null;
    status: string;
    not_searched: boolean;
    action_executed: boolean; // from the sandbox, so it is right even if the case failed
}

interface InitialEvidence {
    source: string;
    observed_at: string;
    available_at: string;
    observation: string;
}

export interface AlertSummary {
    alert_id: string;
    source: string;
    title: string;
    host: string;
    severity: string;
    can_start: boolean;
    detector: string;
    detected_at: string;
    category: string;
    observation: string;
    initial_evidence: InitialEvidence[];
}

export interface CaseDetail {
    case_id: string;
    source: string;
    status: string;
    not_searched: boolean; // the investigation agent was not connected
    action_executed: boolean;
    damaged: boolean; // the saved case cannot be read
    // A running, failed or damaged case may not have all of these.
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
        initial_evidence: InitialEvidence[];
    } | null;
    triage: {
        suspicious: boolean;
        technique: string | null;
        priority: string;
        reasoning: string;
    } | null;
    findings: {
        id: string;
        source: string;
        status: string;
        summary: string;
        flags: string[]; // signs of a prompt injection
        refs: { dataset: string; dataset_version: string; record_id: string }[];
    }[];
    verdict: {
        classification: string;
        severity: string | null;
        confidence: string;
        explanation: string;
        limitations: string[];
    } | null;
    proposed_action: ProposedAction | null;
    warnings: string[]; // empty unless the case waits for a decision
    execution_result: ExecutionResult | null;
    decided: { decision: string; decided_by: string; comment: string | null } | null;
}

export interface TraceRow {
    kind: string;
    name: string | null; // of a step or a search
    started_at: string;
    duration_ms: number | null; // for a decision, how long the case waited for it
    results: number | null;
    error: string | null;
    outcome: string | null;
    // Missing means "not recorded".
    versions: {
        prompt: string | null;
        prompt_sha256: string | null;
        model: string | null;
        model_digest: string | null;
        corpus: string | null;
        retriever: string | null;
        index: string | null;
        commit: string | null;
        files_changed: boolean | null;
    };
}

export interface CaseTrace {
    case_id: string;
    source: string;
    recorded: boolean; // false for a case that is older than the trace
    rows: TraceRow[];
}

export interface GraphAnswer {
    source: string;
    matches: { name: string; kind: string }[];
    // Empty unless there is exactly one match.
    rows: {
        relation: string;
        kind: string;
        name: string;
        detail: string | null;
        valid_until: string | null;
    }[];
    more: boolean; // some rows were left out
}

export interface Monitoring {
    source: string;
    statuses: Record<string, number>;
    // The step and the error are missing if the audit log has no line about the failure.
    failed: { case_id: string; step: string | null; error: string | null }[];
    approved: number;
    rejected: number;
    steps: {
        step: string;
        runs: number;
        errors: number;
        invalid: number; // these four are the kinds of the errors
        cut: number;
        api: number;
        other: number;
        median_ms: number | null; // missing if every run failed
        longest_ms: number | null;
    }[];
    calls: {
        step: string;
        prompt_version: string | null;
        model: string;
        calls: number;
        median_ms: number;
        median_prompt_tokens: number;
        median_answer_tokens: number;
    }[];
    checks: {
        prompt_version: string | null; // missing if the audit log has no line about the answer
        answers: number;
        unknown_ids: number;
        no_ids: number;
        containments: number;
        targets_not_in_alert: number;
    }[];
    tool_calls: {
        // One for each tool, also without a call.
        tools: {
            tool: string;
            calls: number;
            failed: number;
            median_ms: number | null; // missing if no call worked
            errors: Record<string, number>;
        }[];
        cases: number;
        not_traced: number; // older than the trace: nobody knows if one of their calls failed
        not_ready: number; // of the cases with a trace
        approvals: number; // each recorded try to approve, blocked or not
        blocked: number;
    };
    prompts: { version: string; sha256: string; use: string }[];
}

/** The active controls: each list, such as `blocked_ips`, and its targets. */
export type Controls = Record<string, string[]>;
export type Choice = "approve" | "reject";

/** An answer that is not a success. Status 0 means that no answer arrived. */
export class ApiError extends Error {
    constructor(
        readonly status: number,
        readonly detail?: string,
    ) {
        super(`HTTP ${status}`);
    }
}

/** Where the browser keeps the session, and the event that says that it ended. */
export const TOKEN = "cybersoc-session";
export const SIGNED_OUT = "signed-out";

function withToken(options: RequestInit): RequestInit {
    const token = localStorage.getItem(TOKEN);
    return token ? { ...options, headers: { ...options.headers, Authorization: `Bearer ${token}` } } : options;
}

async function request<T>(path: string, options: RequestInit): Promise<T> {
    let response: Response;
    try {
        response = await fetch(path, { cache: "no-store", ...withToken(options) });
        if (response.ok) return (await response.json()) as T;
    } catch {
        throw new ApiError(0);
    }
    if (response.status === 401) {
        localStorage.removeItem(TOKEN);
        window.dispatchEvent(new Event(SIGNED_OUT));
    }
    // The API writes each 409 for the user. Any other text may be internal, so it is never shown.
    const body = response.status === 409 ? await response.json().catch(() => null) : null;
    throw new ApiError(
        response.status,
        typeof body?.detail === "string" ? body.detail : undefined,
    );
}

const get = <T>(path: string, wait = 15_000) =>
    request<T>(path, { signal: AbortSignal.timeout(wait) });

export const listCases = () => get<CaseSummary[]>("/cases");
export const getCase = (id: string) => get<CaseDetail>(`/cases/${encodeURIComponent(id)}`);
export const getTrace = (id: string) =>
    get<CaseTrace>(`/cases/${encodeURIComponent(id)}/trace`);
export const listAlerts = () => get<AlertSummary[]>("/alerts");
export const getControls = () => get<Controls>("/sandbox");
export const getMonitoring = () => get<Monitoring>("/monitoring");
/** The first search also checks the whole graph, so it may take longer. */
export const searchGraph = (name: string) =>
    get<GraphAnswer>(`/graph?name=${encodeURIComponent(name)}`, 60_000);

const post = <T>(path: string, body: unknown) =>
    request<T>(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
    });

export interface Session {
    username: string;
    token: string | null;
}

export const getSession = () => get<Session>("/session");
export async function signIn(username: string, password: string): Promise<Session> {
    const session = await post<Session>("/session", { username, password });
    if (session.token) localStorage.setItem(TOKEN, session.token);
    return session;
}
/** The browser forgets the session at once, even if the server does not answer. */
export async function signOut(): Promise<void> {
    const options = withToken({ method: "DELETE" });
    localStorage.removeItem(TOKEN);
    await fetch("/session", options).catch(() => undefined);
}

export const startCase = (alertId: string) => post<CaseSummary>("/cases", { alert_id: alertId });

/** Sends the action and target that the user saw. The API takes the user from the login. */
export const decide = (id: string, proposed: ProposedAction, decision: Choice, comment: string) =>
    post<ExecutionResult>(`/cases/${encodeURIComponent(id)}/decision`, {
        action: proposed.action,
        target: proposed.target,
        decision,
        comment: comment.trim() || null,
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

export function graphError(error: unknown): string {
    const status = error instanceof ApiError ? error.status : 0;
    if (status === 503)
        return "The knowledge graph is not available. Check the graph service, then search again.";
    if (status === 429) return "Too many searches at once. Try again in a moment.";
    if (status === 422) return "Use 1 to 100 characters.";
    if (status === 500) return "The search failed. The server log says why.";
    return COMMON[status] ?? "Not available. Try again in a moment.";
}

export function startError(error: unknown): string {
    const status = error instanceof ApiError ? error.status : 0;
    if (status === 404) return "This alert does not exist.";
    if (error instanceof ApiError && status === 409)
        return error.detail ?? "This alert already has a case. It was not started again.";
    if (status === 422) return "The API did not accept this request. Nothing was started.";
    return COMMON[status] ?? "It may not have started. Check the list of cases before trying again.";
}

export function decisionError(error: unknown): string {
    const status = error instanceof ApiError ? error.status : 0;
    if (status === 409) {
        if (error instanceof ApiError && error.detail) return `Nothing was changed. ${error.detail}`;
        return "Nothing was changed now: this case was already decided, or its action changed.";
    }
    if (status === 422) return "The API did not accept this request. Nothing was executed.";
    return COMMON[status] ?? "The result is unknown. Check the case below before trying again.";
}

export interface ActivityEvent {
    event_id: string;
    at: string;
    case_id: string;
    kind: string;
    outcome: string | null;
}

interface ActivityPage {
    events: ActivityEvent[];
    next_cursor: string | null;
}

export const getActivity = (params: URLSearchParams) => get<ActivityPage>(`/activity?${params}`);
