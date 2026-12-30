import { type FormEvent, useRef, useState } from "react";

import { type GraphAnswer, graphError, searchGraph } from "../api";
import { FakeLabel } from "../components/Badge";
import { exact, utc, words } from "../text";

/** What is connected to one host or user, one level away. */
export function GraphSearch() {
    const [text, setText] = useState("");
    const [answer, setAnswer] = useState<GraphAnswer | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [searching, setSearching] = useState(false);
    const newest = useRef(0); // an old answer must not replace a newer one

    async function search(name: string) {
        if (!name.trim()) return;
        const mine = ++newest.current;
        setText(name);
        setSearching(true);
        setAnswer(null);
        setError(null);
        try {
            const found = await searchGraph(name.trim());
            if (mine === newest.current) setAnswer(found);
        } catch (failure) {
            if (mine === newest.current) setError(graphError(failure));
        }
        if (mine === newest.current) setSearching(false);
    }

    function submit(event: FormEvent) {
        event.preventDefault();
        void search(text);
    }

    return (
        <>
            <div className="heading">
                <h1>Knowledge graph</h1>
                {answer && <FakeLabel source={answer.source} />}
            </div>
            <form className="search" role="search" onSubmit={submit}>
                <label>
                    Host or user
                    <input
                        value={text}
                        maxLength={100}
                        placeholder="db-01 or nadia.benali"
                        onChange={(event) => setText(event.target.value)}
                    />
                </label>
                <button className="start">Search</button>
            </form>
            <p className="quiet">
                Shows direct connections only. Past cases and work orders are not shown here.
            </p>
            {error && (
                <p className="notice error" role="alert">
                    {error}
                </p>
            )}
            {searching && (
                <p className="quiet" role="status">
                    Searching… The first search can take longer.
                </p>
            )}
            {answer && <Result answer={answer} choose={(name) => void search(name)} />}
        </>
    );
}

function Result({ answer, choose }: { answer: GraphAnswer; choose: (name: string) => void }) {
    const { matches, rows, more } = answer;
    if (matches.length === 0) return <p>No host or user has this name.</p>;
    if (matches.length > 1)
        return (
            <section>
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
    return (
        <>
            <h2>
                {exact(matches[0].name)} ({matches[0].kind})
            </h2>
            {rows.length === 0 && <p>No connection to show.</p>}
            {rows.length > 0 && (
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
                            {rows.map((row, index) => (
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
        </>
    );
}
