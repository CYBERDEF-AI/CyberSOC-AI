import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";

import { ApiError, listCases, TOKEN } from "./api";
import { Gate, useAccount } from "./session";

const PASSWORD = "a long password";

function Inside() {
    const account = useAccount();
    return (
        <>
            <p>console of {account?.username}</p>
            {account?.leave && <button onClick={account.leave}>Sign out</button>}
        </>
    );
}

/** A server with one user. `open` is the token that it accepts. */
function server({ open = "", login = true } = {}) {
    const state = { open, online: true };
    const fake = vi.fn(async (path: string, options: RequestInit = {}) => {
        if (!state.online) throw new TypeError("Failed to fetch");
        const answer = (status: number, body: unknown = {}) => new Response(JSON.stringify(body), { status });
        const sent = (options.headers as Record<string, string> | undefined)?.Authorization;
        if (options.method === "POST") {
            if (JSON.parse(String(options.body)).password !== PASSWORD) return answer(401);
            state.open = "token-2";
            return answer(200, { username: "analyst1", token: state.open });
        }
        if (options.method === "DELETE") return answer(200);
        if (!login) return answer(200, { username: "local-analyst", token: null });
        const known = state.open && sent === `Bearer ${state.open}`;
        return known ? answer(200, path === "/session" ? { username: "analyst1", token: null } : []) : answer(401);
    });
    vi.stubGlobal("fetch", fake);
    return { state, fake };
}

const show = () => render(<Gate><Inside /></Gate>);
async function enter(password: string) {
    fireEvent.change(await screen.findByLabelText("Username"), { target: { value: " analyst1 " } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: password } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

test("nothing of the console is shown before the sign-in", async () => {
    server();
    show();
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeTruthy();
    expect(screen.queryByText(/console of/)).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
});

test("a right password opens the console, and a wrong one is explained", async () => {
    const { fake } = server();
    show();
    await enter("wrong");
    expect((await screen.findByRole("alert")).textContent).toBe("Wrong username or password.");
    expect(localStorage.getItem(TOKEN)).toBeNull();
    await enter(PASSWORD);
    expect(await screen.findByText("console of analyst1")).toBeTruthy();
    expect(localStorage.getItem(TOKEN)).toBe("token-2");
    expect(JSON.parse(String(fake.mock.lastCall?.[1]?.body)).username).toBe("analyst1");
});

test("a reload keeps the session, and signing out ends it", async () => {
    localStorage.setItem(TOKEN, "token-1");
    const { fake } = server({ open: "token-1" });
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeTruthy();
    expect(localStorage.getItem(TOKEN)).toBeNull();
    const last = fake.mock.lastCall!;
    expect([last[0], last[1]?.method, (last[1]?.headers as Record<string, string>).Authorization])
        .toEqual(["/session", "DELETE", "Bearer token-1"]);
});

test("a session that ends brings back the sign-in and says why", async () => {
    localStorage.setItem(TOKEN, "token-1");
    const { state } = server({ open: "token-1" });
    show();
    await screen.findByText("console of analyst1");
    state.open = "";
    await act(async () => {
        await expect(listCases()).rejects.toBeInstanceOf(ApiError);
    });
    expect(screen.getByRole("alert").textContent).toMatch(/Your session ended/);
});

test("without a login on the server, the console opens and has no sign-out", async () => {
    server({ login: false });
    show();
    expect(await screen.findByText("console of local-analyst")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
});

test("a server that is off is explained, and the page tries again", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    localStorage.setItem(TOKEN, "token-1");
    const { state } = server({ open: "token-1" });
    state.online = false;
    show();
    expect((await screen.findByRole("alert")).textContent).toMatch(/does not answer/);
    expect(localStorage.getItem(TOKEN)).toBe("token-1");
    state.online = true;
    await act(() => vi.advanceTimersByTimeAsync(3_000));
    await waitFor(() => expect(screen.getByText("console of analyst1")).toBeTruthy());
});

test("the password can be shown and hidden", async () => {
    server();
    show();
    const field = await screen.findByLabelText<HTMLInputElement>("Password");
    fireEvent.click(screen.getByRole("button", { name: "Show password" }));
    expect(field.type).toBe("text");
    fireEvent.click(screen.getByRole("button", { name: "Hide password" }));
    expect(field.type).toBe("password");
});
