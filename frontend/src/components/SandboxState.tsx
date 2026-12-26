import type { Sandbox } from "../api";
import { loadError } from "../api";
import { words } from "../text";

/** What was changed in the fake company. */
export function SandboxState({ data, error }: { data?: Sandbox; error?: unknown }) {
    return (
        <section aria-labelledby="sandbox">
            <h2 id="sandbox">Sandbox state</h2>
            {error !== undefined && <p className="notice error">{loadError(error)}</p>}
            {data && (
                <dl className="tiles">
                    {Object.entries(data).map(([kind, targets]) => (
                        <div key={kind}>
                            <dt>{kind === "blocked_ips" ? "Blocked IPs" : words(kind)}</dt>
                            {targets.length === 0 && <dd className="quiet">None</dd>}
                            {targets.map((target) => (
                                <dd key={target}>
                                    <code>{target}</code>
                                </dd>
                            ))}
                        </div>
                    ))}
                </dl>
            )}
        </section>
    );
}
