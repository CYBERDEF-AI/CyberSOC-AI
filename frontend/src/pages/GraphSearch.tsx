import { type CSSProperties, type FormEvent, useEffect, useRef, useState } from "react";

import { type GraphAnswer, getControls, graphError, listAlerts, searchGraph } from "../api";
import { TestLabel } from "../components/Badge";
import { pageParams, setPageParams } from "../navigation";
import { exact, shortHost, utc, words } from "../text";
import { useLoad } from "../useLoad";

type Row = GraphAnswer["rows"][number];

/** What is connected to one host or user, one level away. */
export function GraphSearch({ suggestions, embedded = false }: { suggestions?: string[]; embedded?: boolean }) {
    const [text, setText] = useState(() => (embedded ? suggestions?.[0] : pageParams().get("name")) ?? "");
    const [answer, setAnswer] = useState<GraphAnswer | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [searching, setSearching] = useState(false);
    const newest = useRef(0); // an old answer must not replace a newer one

    async function search(name: string) {
        if (!name.trim()) return;
        const mine = ++newest.current;
        setText(name);
        if (!embedded) setPageParams({ name });
        setSearching(true);
        setError(null);
        try {
            const found = await searchGraph(name.trim());
            if (mine === newest.current) setAnswer(found);
        } catch (failure) {
            if (mine === newest.current) {
                setAnswer(null);
                setError(graphError(failure));
            }
        }
        if (mine === newest.current) setSearching(false);
    }

    useEffect(() => {
        if (text) void search(text);
        return () => { newest.current++; };
        // The starting entity is set by the case or the shared graph link.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    function submit(event: FormEvent) {
        event.preventDefault();
        void search(text);
    }

    return (
        <div className={embedded ? "graph-page embedded" : "graph-page"}>
            {!embedded && (
                <header className="page-heading">
                    <div>
                        <h1>Knowledge graph</h1>
                        <p className="quiet">See who uses a host, what runs on it and which rules cover it.</p>
                    </div>
                    {answer && <TestLabel source={answer.source} />}
                </header>
            )}
            <form className="toolbar" role="search" onSubmit={submit}>
                <input
                    aria-label="Host or user"
                    type="search"
                    value={text}
                    maxLength={100}
                    placeholder="Host or user, such as db-01 or nadia.benali"
                    onChange={(event) => setText(event.target.value)}
                />
                <button>Search</button>
                {embedded && suggestions && suggestions.length > 1 &&
                    <Suggestions names={suggestions} choose={(name) => void search(name)} />}
            </form>
            {error && (
                <p className="notice error" role="alert">
                    {error}
                </p>
            )}
            {searching && !answer && (
                <p className="quiet searching" role="status">
                    Searching… The first search can take longer.
                </p>
            )}
            {!embedded && !answer && !searching && !error && <Start choose={(name) => void search(name)} />}
            {answer && (
                <div aria-busy={searching}>
                    <Result key={`${answer.matches[0]?.name}/${answer.matches.length}`} answer={answer}
                        choose={(name) => void search(name)} />
                </div>
            )}
        </div>
    );
}

function Suggestions({ names, choose }: { names: string[]; choose: (name: string) => void }) {
    return (
        <div className="suggestions">
            {names.map((name) => (
                <button type="button" key={name} title={exact(name)} onClick={() => choose(name)}>
                    <code>{shortHost(name)}</code>
                </button>
            ))}
        </div>
    );
}

/** The hosts that have alerts now, because those are the ones to look up. */
function Start({ choose }: { choose: (name: string) => void }) {
    const { data } = useLoad(listAlerts);
    const hosts = [...new Set(data?.map((alert) => alert.host))].sort();
    return (
        <div className="panel empty">
            <p><strong>Search for a host or a user</strong></p>
            {hosts.length > 0 && <>
                <p className="quiet">Or start with a host that has alerts.</p>
                <Suggestions names={hosts} choose={choose} />
            </>}
        </div>
    );
}

function Result({ answer, choose }: { answer: GraphAnswer; choose: (name: string) => void }) {
    const { matches, rows, more } = answer;
    const controls = useLoad(getControls);
    const [view, setView] = useState("graph");
    const [filter, setFilter] = useState("");
    const [selected, setSelected] = useState<number | null>(null);
    const kinds = [...new Set(rows.map((row) => row.kind))].sort();
    const visible = rows.map((row, index) => ({ row, index })).filter(({ row }) => !filter || row.kind === filter);
    const detail = selected === null ? undefined : rows[selected];
    if (matches.length === 0)
        return <div className="panel empty"><p>No host or user has this name.</p></div>;
    if (matches.length > 1)
        return (
            <section className="panel padded">
                <h2>Several names match. Choose one.</h2>
                <div className="buttons">
                    {matches.map((match) => (
                        <button key={`${match.kind} ${match.name}`} onClick={() => choose(match.name)}>
                            {exact(match.name)}
                        </button>
                    ))}
                </div>
            </section>
        );
    const [root] = matches;
    const isolated = controls.data?.isolated_hosts?.includes(root.name);
    return (
        <div className="panel graph-result">
            <div className="graph-head">
                <h2>{exact(root.name)}</h2>
                <span className="quiet">{words(root.kind)}, {rows.length} {rows.length === 1 ? "connection" : "connections"}</span>
                {isolated && <span className="badge contained">Isolated</span>}
                {rows.length > 0 && <div className="graph-controls">
                    <select aria-label="Filter entity types" value={filter} onChange={(event) => {
                        setFilter(event.target.value);
                        setSelected(null);
                    }}>
                        <option value="">All types</option>
                        {kinds.map((kind) => <option key={kind} value={kind}>{words(kind)}</option>)}
                    </select>
                    <div className="switch">
                        <button aria-pressed={view === "graph"} onClick={() => setView("graph")}>Graph view</button>
                        <button aria-pressed={view === "table"} onClick={() => setView("table")}>Table view</button>
                    </div>
                </div>}
            </div>
            {rows.length === 0 && <p className="padded">No connection to show.</p>}
            {rows.length > 0 && view === "graph" && <>
                <Map key={filter} root={root} nodes={visible} selected={selected} select={setSelected} />
                <div className="graph-detail" aria-live="polite">
                    {detail ? <>
                        <strong>{exact(detail.name)}</strong>
                        <span>{words(detail.relation)}</span>
                        {detail.detail && <span>{exact(detail.detail)}</span>}
                        {detail.valid_until && <span>Until {utc(detail.valid_until)}</span>}
                        {canExplore(root.kind, detail) &&
                            <button onClick={() => choose(detail.name)}>Explore connections</button>}
                    </> : <span className="quiet">Select an entity to see its details.</span>}
                </div>
            </>}
            {rows.length > 0 && view === "table" && (
                <div className="table">
                    <table>
                        <thead>
                            <tr>
                                <th>Relation</th>
                                <th>Type</th>
                                <th>Name</th>
                                <th>Detail</th>
                                <th>Valid until</th>
                            </tr>
                        </thead>
                        <tbody>
                            {visible.map(({ row, index }) => (
                                <tr key={index}>
                                    <td>{words(row.relation)}</td>
                                    <td>{words(row.kind)}</td>
                                    <td>{exact(row.name)}</td>
                                    <td>{row.detail && exact(row.detail)}</td>
                                    <td className="time">{row.valid_until && utc(row.valid_until)}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
            {more && <p className="notice">More results exist. Only the first {rows.length} are shown.</p>}
        </div>
    );
}

/** Only hosts and users can be searched. An access row names a person, a host or a network. */
const canExplore = (root: string, row: Row) =>
    ["host", "user"].includes(row.kind) || (row.kind === "access" && (root === "host" || row.name.includes(".")));

interface Node {
    row: Row;
    index: number;
}
interface Group {
    title: string;
    nodes: Node[];
}

// The same heights draw the lines and the boxes, so both always meet.
const ROW = 38;
const HEAD = 30;
const GAP = 16;
const sizeOf = (group: Group) => HEAD + group.nodes.length * ROW;
const heightOf = (side: Group[]) =>
    side.reduce((sum, group) => sum + sizeOf(group), 0) + Math.max(0, side.length - 1) * GAP;

/** The entity in the middle, and its connections in groups on both sides. */
function Map({ root, nodes, selected, select }: {
    root: GraphAnswer["matches"][number];
    nodes: Node[];
    selected: number | null;
    select: (index: number) => void;
}) {
    const [hovered, hover] = useState<number | null>(null);
    const groups: Group[] = [];
    for (const node of nodes) {
        const title = words(node.row.relation);
        const group = groups.find((item) => item.title === title);
        if (group) group.nodes.push(node);
        else groups.push({ title, nodes: [node] });
    }
    const left: Group[] = [];
    const right: Group[] = [];
    for (const group of [...groups].sort((a, b) => b.nodes.length - a.nodes.length))
        (heightOf(left) < heightOf(right) ? left : right).push(group);
    const height = Math.max(heightOf(left), heightOf(right), 180);
    const active = hovered ?? selected;
    const side = (list: Group[], name: "left" | "right") => (
        <div className={`graph-side ${name}`}>
            {list.map((group) => (
                <div className="graph-group" key={group.title}>
                    <h3>{group.title}</h3>
                    <ul>
                        {group.nodes.map(({ row, index }) => (
                            <li key={index}>
                                <button className={row.valid_until ? "graph-node ended" : "graph-node"}
                                    aria-label={exact(row.name)} aria-pressed={selected === index}
                                    title={exact(row.name)} onClick={() => select(index)}
                                    onMouseEnter={() => hover(index)} onMouseLeave={() => hover(null)}>
                                    <span>{exact(row.name)}</span>
                                    {row.detail && <small>{exact(row.detail)}</small>}
                                </button>
                            </li>
                        ))}
                    </ul>
                </div>
            ))}
        </div>
    );
    const style = { "--row": `${ROW}px`, "--head": `${HEAD}px`, "--gap": `${GAP}px`, "--height": `${height}px` };
    return (
        <div className="graph-map" style={style as CSSProperties}>
            {side(left, "left")}
            <Links side={left} height={height} active={active} flip />
            <div className="graph-root">
                <strong>{exact(root.name)}</strong>
                <small>{words(root.kind)}</small>
            </div>
            <Links side={right} height={height} active={active} />
            {side(right, "right")}
        </div>
    );
}

function Links({ side, height, active, flip = false }: {
    side: Group[];
    height: number;
    active: number | null;
    flip?: boolean;
}) {
    const line = (y: number) => {
        const [from, to] = flip ? [100, 0] : [0, 100];
        return `M ${from} ${height / 2} C 50 ${height / 2}, 50 ${y}, ${to} ${y}`;
    };
    const lines: { index: number; y: number }[] = [];
    let top = (height - heightOf(side)) / 2;
    for (const group of side) {
        group.nodes.forEach(({ index }, place) =>
            lines.push({ index, y: top + HEAD + (place + 0.5) * ROW }));
        top += sizeOf(group) + GAP;
    }
    // The last line is on top of the others.
    lines.sort((a, b) => Number(a.index === active) - Number(b.index === active));
    return (
        <svg className={flip ? "graph-links flip" : "graph-links"} viewBox={`0 0 100 ${height}`}
            preserveAspectRatio="none" aria-hidden="true">
            {lines.map(({ index, y }) => (
                <path key={index} d={line(y)} className={index === active ? "active" : undefined} />
            ))}
        </svg>
    );
}
