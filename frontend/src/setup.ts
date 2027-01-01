import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";

// jsdom has no modal dialogs yet.
HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
};

afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    window.history.replaceState(null, "", "#/");
    sessionStorage.clear();
    localStorage.clear();
});
