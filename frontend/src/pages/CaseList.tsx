import { getSandbox, listCases, loadError } from "../api";
import { FakeLabel, Severity, Status } from "../components/Badge";
import { SandboxState } from "../components/SandboxState";
import { utc } from "../text";
import { useLoad } from "../useLoad";

export function CaseList() {
    const cases = useLoad(listCases, (all) => all.some((item) => item.status === "running"));
    const sandbox = useLoad(getSandbox);
    return (
        <>
            <div className="heading">
                <h1>Cases</h1>
            </div>
            {cases.error !== undefined && (
                <p className="notice error" role="alert">
                    {loadError(cases.error)}
                </p>
            )}
            {!cases.data && cases.error === undefined && <p className="quiet">Loading…</p>}
            {cases.data?.length === 0 && <p className="quiet">There is no case yet.</p>}
            {cases.data && cases.data.length > 0 && (
                <div className="table">
                    <table>
                        <thead>
                            <tr>
                                <th>Case</th>
                                <th>Alert</th>
                                <th>Host</th>
                                <th>Detected</th>
                                <th>Severity</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            {cases.data.map((item) => (
                                <tr key={item.case_id}>
                                    <td>
                                        <a href={`#/cases/${encodeURIComponent(item.case_id)}`}>
                                            {item.case_id}
                                        </a>
                                        <FakeLabel source={item.source} />
                                    </td>
                                    <td>{item.title}</td>
                                    <td>{item.host}</td>
                                    <td className="time">{utc(item.detected_at)}</td>
                                    <td>
                                        <Severity value={item.severity} />
                                    </td>
                                    <td>
                                        <Status value={item.status} />
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
            <SandboxState data={sandbox.data} error={sandbox.error} />
        </>
    );
}
