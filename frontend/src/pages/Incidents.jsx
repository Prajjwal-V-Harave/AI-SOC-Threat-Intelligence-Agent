import { useState } from "react";
import { Link } from "react-router-dom";
import { errMsg, get } from "../api";
import { Btn, Card, ErrorBox, ModeBadge, SeverityBadge, Spinner, StatusBadge, fmt, useLoad } from "../components/ui.jsx";

const SELECT = "rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm";

export default function Incidents() {
  const [f, setF] = useState({ severity: "", status: "", category: "", q: "" });
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useLoad(
    () => get("/incidents", { ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)), page, page_size: 15 }),
    [f.severity, f.status, f.category, f.q, page]
  );
  const set = (k) => (e) => { setPage(1); setF({ ...f, [k]: e.target.value }); };

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Incidents</h1>
      <Card>
        <div className="flex flex-wrap gap-3">
          <input value={f.q} onChange={set("q")} placeholder="Search IP, category, description" className={`${SELECT} w-64`} maxLength={100} />
          <select value={f.severity} onChange={set("severity")} className={SELECT}>
            <option value="">All severities</option>{["Critical", "High", "Medium", "Low"].map((s) => <option key={s}>{s}</option>)}
          </select>
          <select value={f.status} onChange={set("status")} className={SELECT}>
            <option value="">All statuses</option>{["Open", "Investigating", "Resolved", "False Positive"].map((s) => <option key={s}>{s}</option>)}
          </select>
          <select value={f.category} onChange={set("category")} className={SELECT}>
            <option value="">All categories</option>
            {["Credential Access", "Suspicious Login", "Reconnaissance", "Suspicious Network Activity", "Data Exfiltration", "Privilege Escalation"].map((s) => <option key={s}>{s}</option>)}
          </select>
        </div>
      </Card>
      <ErrorBox message={error && errMsg(error)} onRetry={reload} />
      {loading && !data ? <Spinner /> : data && (
        <Card>
          {data.items.length === 0 ? (
            <p className="text-sm text-slate-400">No incidents match. Run the demo pipeline from the Dashboard or run detection on a dataset.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-xs uppercase text-slate-400">
                  <tr><th className="pb-2">ID</th><th>Severity</th><th>Category</th><th>Source</th><th>Summary</th><th>Status</th><th>AI</th><th>Created</th></tr>
                </thead>
                <tbody>
                  {data.items.map((i) => (
                    <tr key={i.id} className="border-t border-slate-800 align-top hover:bg-slate-800/40">
                      <td className="py-2 pr-3"><Link to={`/incidents/${i.id}`} className="font-mono text-sky-400 hover:underline">{i.public_id}</Link></td>
                      <td className="pr-3"><SeverityBadge severity={i.severity} /></td>
                      <td className="pr-3">{i.category}</td>
                      <td className="pr-3 font-mono text-xs">{i.source_ip || "-"}</td>
                      <td className="max-w-md pr-3 text-slate-300">{i.description}</td>
                      <td className="pr-3"><StatusBadge status={i.status} /></td>
                      <td className="pr-3"><ModeBadge mode={i.analysis_mode} /></td>
                      <td className="whitespace-nowrap text-xs text-slate-400">{fmt(i.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="mt-3 flex items-center justify-between text-sm text-slate-400">
            <span>{data.total} incident(s)</span>
            <span className="flex items-center gap-2">
              <Btn variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Prev</Btn>
              Page {data.page} / {data.pages}
              <Btn variant="ghost" disabled={page >= data.pages} onClick={() => setPage(page + 1)}>Next</Btn>
            </span>
          </div>
        </Card>
      )}
    </div>
  );
}
