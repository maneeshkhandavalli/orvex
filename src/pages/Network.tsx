import { useMemo, useState } from "react";
import { api } from "../api";
import { Empty, ErrorBox, PageHeader, RiskBadge, SearchBox, Segmented, Spinner, rowClass, useAsync } from "../components";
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

const stateClass: Record<string, string> = {
  ESTABLISHED: "st-est",
  LISTEN: "st-listen",
};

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
        title="network"
        path="~/net"
        cmd={`netstat --tcp --owner${filter === "all" ? "" : filter === "listening" ? " --listening" : " --established"}`}
        subtitle="Which programs are talking to the network right now. Risk reflects the program making the connection."
        actions={
          <button className="btn" onClick={list.reload} disabled={list.loading}>
            refresh
          </button>
        }
      />
      <div className="toolbar">
        <Segmented<Filter>
          value={filter}
          onChange={setFilter}
          options={[
            { value: "established", label: "active", count: count("ESTABLISHED") },
            { value: "listening", label: "listening", count: count("LISTEN") },
            { value: "all", label: "all", count: data.length },
          ]}
        />
        <SearchBox value={q} onChange={setQ} placeholder="filter program, address, port or PID" />
      </div>
      {list.loading && !list.data ? (
        <Spinner label="reading the TCP connection table…" />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={list.reload} />
      ) : shown.length === 0 ? (
        <Empty title="No connections" />
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th style={{ width: 150 }}>risk</th>
              <th>program</th>
              <th className="num" style={{ width: 80 }}>pid</th>
              <th style={{ width: 240 }}>remote</th>
              <th style={{ width: 200 }}>local</th>
              <th style={{ width: 150 }}>state</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((c, i) => (
              <tr
                key={`${c.protocol}-${c.local_address}-${c.local_port}-${c.remote_address}-${c.remote_port}-${i}`}
                className={rowClass(c.assessment.level)}
              >
                <td>
                  <RiskBadge level={c.assessment.level} score={c.assessment.score} />
                </td>
                <td className="strong" title={c.exe ?? undefined}>
                  {c.process_name ?? <span className="muted">unknown</span>}
                </td>
                <td className="num">{c.pid}</td>
                <td className="addr">
                  {c.state === "LISTEN" ? (
                    <span className="muted">—</span>
                  ) : (
                    <>
                      {c.remote_address}
                      <span className="port">:{c.remote_port}</span>
                      {isLocal(c.remote_address) && <span className="tag">local</span>}
                    </>
                  )}
                </td>
                <td className="addr">
                  {c.local_address}
                  <span className="port">:{c.local_port}</span>
                </td>
                <td>
                  <span className={`conn-state ${stateClass[c.state] ?? ""}`}>{c.state.toLowerCase().replace(/_/g, " ")}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
