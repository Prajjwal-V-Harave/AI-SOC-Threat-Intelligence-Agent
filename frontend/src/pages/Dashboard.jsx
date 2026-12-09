import { useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { errMsg, get, post } from "../api";
import { Btn, Card, ErrorBox, SEV_COLOR, SeverityBadge, Spinner, useLoad } from "../components/ui.jsx";

function Stat({ label, value, tone = "text-slate-100" }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4">
      <div className="text-xs uppercase tracking-wider text-slate-400">{label}</div>
      <div className={`mt-1 text-3xl font-bold ${tone}`}>{value}</div>
    </div>
  );
}

const tip = { contentStyle: { background: "#0f172a", border: "1px solid #334155", borderRadius: 6, color: "#e2e8f0" } };

export default function Dashboard() {
  const { data, error, loading, reload } = useLoad(() => get("/dashboard/summary"), []);
  const [running, setRunning] = useState(false);
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);

  async function runDemo() {
    setRunning(true); setErr(null); setMsg(null);
    try {
      const r = await post("/demo/run");
      setMsg(`Analysed ${r.events_scanned} events: ${r.new_detections} new detections, ${r.new_incidents} new incidents (${r.analysis_mode} analysis).`);
      reload();
    } catch (e) { setErr(errMsg(e)); } finally { setRunning(false); }
  }

  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={errMsg(error)} onRetry={reload} />;
  const t = data.totals;
  const empty = t.incidents === 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Security Overview</h1>
          <p className="text-sm text-slate-400">Deterministic detections, correlated into incidents, explained with threat intelligence.</p>
        </div>
        <Btn onClick={runDemo} disabled={running}>{running ? "Running pipeline..." : "Load demo & run detection"}</Btn>
      </div>
      <ErrorBox message={err} />
      {msg && <div className="rounded border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-sm text-emerald-200">{msg}</div>}

      {empty ? (
        <Card><p className="text-sm text-slate-300">No incidents yet. Click <b>Load demo &amp; run detection</b>, or upload logs under <Link className="text-sky-400 underline" to="/logs">Logs &amp; Datasets</Link> and run detection on them.</p></Card>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
            <Stat label="Log events" value={t.events.toLocaleString()} />
            <Stat label="Detections" value={t.detections} />
            <Stat label="Incidents" value={t.incidents} />
            <Stat label="Open / investigating" value={t.open_incidents} tone="text-amber-300" />
            <Stat label="Critical" value={t.critical_incidents} tone="text-red-400" />
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Incidents by severity">
              <ResponsiveContainer width="100%" height={240}>
                <PieChart>
                  <Pie data={data.severity_distribution.filter((d) => d.value > 0)} dataKey="value" nameKey="name" innerRadius={50} outerRadius={85} paddingAngle={2}>
                    {data.severity_distribution.filter((d) => d.value > 0).map((d) => <Cell key={d.name} fill={SEV_COLOR[d.name]} stroke="none" />)}
                  </Pie>
                  <Tooltip {...tip} /><Legend />
                </PieChart>
              </ResponsiveContainer>
            </Card>
            <Card title="Incidents by category" className="lg:col-span-2">
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={data.category_distribution} layout="vertical" margin={{ left: 40 }}>
                  <CartesianGrid stroke="#1e293b" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} stroke="#94a3b8" />
                  <YAxis type="category" dataKey="name" width={170} stroke="#94a3b8" tick={{ fontSize: 12 }} />
                  <Tooltip {...tip} />
                  <Bar dataKey="value" fill="#38bdf8" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </Card>
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Detections over time (UTC, by hour)" className="lg:col-span-2">
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={data.detections_timeline}>
                  <CartesianGrid stroke="#1e293b" vertical={false} />
                  <XAxis dataKey="label" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} stroke="#94a3b8" />
                  <Tooltip {...tip} />
                  <Bar dataKey="detections" fill="#a78bfa" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </Card>
            <Card title="Top source IPs">
              <table className="w-full text-sm">
                <tbody>
                  {data.top_source_ips.map((r) => (
                    <tr key={r.src_ip} className="border-b border-slate-800/70 last:border-0">
                      <td className="py-1.5 font-mono text-xs">{r.src_ip}</td>
                      <td className="text-slate-400">{r.detections}x</td>
                      <td className="text-right"><SeverityBadge severity={r.max_severity} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          </div>
          <div className="text-right"><Link to="/incidents" className="text-sm text-sky-400 hover:underline">View all incidents &rarr;</Link></div>
        </>
      )}
    </div>
  );
}
