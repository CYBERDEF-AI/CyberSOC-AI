import { Ban, CircleHelp, Ticket, Unplug, UserX } from "lucide-react";

const ICONS: Record<string, typeof Ban> = {
    block_ip: Ban,
    isolate_host: Unplug,
    disable_user: UserX,
    open_ticket: Ticket,
};

export function ActionIcon({ action, size = 18 }: { action: string; size?: number }) {
    const Icon = Object.hasOwn(ICONS, action) ? ICONS[action] : CircleHelp;
    return <Icon size={size} aria-hidden="true" />;
}
