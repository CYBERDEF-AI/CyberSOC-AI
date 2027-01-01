import { useEffect, useRef } from "react";

/** Opens a modal dialog, and gives the keyboard back to where it was when the dialog goes away. */
export function useDialog() {
    const dialog = useRef<HTMLDialogElement>(null);
    useEffect(() => {
        const before = document.activeElement;
        dialog.current?.showModal();
        return () => {
            if (before instanceof HTMLElement && before.isConnected) before.focus();
        };
    }, []);
    return dialog;
}
