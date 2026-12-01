import { useMemo, useState } from "react";
import { api } from "../api";
import { Empty, ErrorBox, PageHeader, RiskBadge, SearchBox, Segmented, Spinner, useAsync } from "../components";
import { levelOrder } from "../format";

type Filter = "established" | "listening" | "all";

function isLocal(addr: string) {
  return (
    addr === "127.0.0.1" ||
    addr === "::1" ||
    addr.startsWith("10.") ||
    addr.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(addr) ||
    addr.startsWith("fe80:")
  );
}

export default function Network() {
  const list = useAsync(api.connections);
  const [filter, setFilter] = useState<Filter>("established");
  const [q, setQ] = useState("");

  const data = list.data ?? [];
  const shown = useMemo(() => {
    const n = q.trim().toLowerCase();
    return data
      .filter((c) =>
        filter === "established" ? c.state === "ESTABLISHED" : filter === "listening" ? c.state === "LISTEN" : true,
      )
      .filter(
        (c) =>
          !n ||
          (c.process_name ?? "").toLowerCase().includes(n) ||
          c.remote_address.includes(n) ||
          String(c.remote_port) === n ||
          String(c.local_port) === n ||
          String(c.pid) === n,
      )
      .sort((a, b) => levelOrder[b.assessment.level] - levelOrder[a.assessment.level]);
  }, [data, filter, q]);

  const count = (s: string) => data.filter((c) => c.state === s).length;

  return (
    <div className="page">
      <PageHeader
        title="Network connections"
        subtitle="Which programs are talking to the network right now. Risk reflects the program making the connection."
        actions={
          <button className="btn ghost" onClick={list.reload} disabled={list.loading}>
            Refresh
          </button>
        }
      />
      <div className="toolbar">
        <Segmented<Filter>
          value={filter}
          onChange={setFilter}
          options={[
            { value: "established", label: "Active", count: count("ESTABLISHED") },
            { value: "listening", label: "Listening", count: count("LISTEN") },
            { value: "all", label: "All", count: data.length },
          ]}
        />
        <SearchBox value={q} onChange={setQ} placeholder="Search program, address, port or PID" />
      </div>
      {list.loading && !list.data ? (
        <Spinner label="Reading connection table…" />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={list.reload} />
      ) : shown.length === 0 ? (
        <Empty title="No connections" />
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th style={{ width: 150 }}>Risk</th>
              <th>Program</th>
              <th style={{ width: 80 }}>PID</th>
              <th style={{ width: 220 }}>Remote</th>
              <th style={{ width: 185 }}>Local</th>
              <th style={{ width: 120 }}>State</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((c, i) => (
              <tr key={`${c.protocol}-${c.local_address}-${c.local_port}-${c.remote_address}-${c.remote_port}-${i}`}>
                <td>
                  <RiskBadge level={c.assessment.level} score={c.assessment.score} />
                </td>
                <td className="strong" title={c.exe ?? undefined}>
                  {c.process_name ?? <span className="muted">unknown</span>}
                </td>
                <td className="mono">{c.pid}</td>
                <td className="mono">
                  {c.state === "LISTEN" ? (
                    <span className="muted">—</span>
                  ) : (
                    <>
                      {c.remote_address}:{c.remote_port}
                      {isLocal(c.remote_address) && <span className="tag">local</span>}
                    </>
                  )}
                </td>
                <td className="mono">
                  {c.local_address}:{c.local_port}
                </td>
                <td>{c.state.toLowerCase().replace(/_/g, " ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
