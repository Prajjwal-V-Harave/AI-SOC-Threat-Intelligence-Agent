import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import api, { apiBase, errMsg, get, patch, post } from "../api";
import { Btn, Card, ErrorBox, ModeBadge, SeverityBadge, Spinner, StatusBadge, fmt, useLoad } from "../components/ui.jsx";

const STATUSES = ["Open", "Investigating", "Resolved", "False Positive"];

function List({ items, ordered }) {
  if (!items?.length) return <p className="text-sm text-slate-500">None.</p>;
  const Tag = ordered ? "ol" : "ul";
  return <Tag className={`space-y-1 pl-5 text-sm text-slate-200 ${ordered ? "list-decimal" : "list-disc"}`}>{items.map((x, i) => <li key={i}>{x}</li>)}</Tag>;
}

function Evidence({ datasetId, ids }) {
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState(null);
  const shown = ids.slice(0, 12);
  async function load() {
    try {
      setRows(await Promise.all(shown.map((id) => get(`/logs/datasets/${datasetId}/events/${id}`))));
    } catch (e) { setErr(errMsg(e)); }
  }
  if (!rows) return <div><Btn variant="ghost" onClick={load}>Show evidence events ({ids.length})</Btn> <ErrorBox message={err} /></div>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead className="text-left text-slate-400"><tr><th>ID</th><th>Time</th><th>Src IP</th><th>Dst</th><th>User</th><th>Type</th><th>Outcome</th><th>Message</th></tr></thead>
        <tbody>
          {rows.map((e) => (
            <tr key={e.id} className="border-t border-slate-800">
              <td className="py-1 pr-2 font-mono">{e.id}</td><td className="pr-2 whitespace-nowrap">{fmt(e.timestamp)}</td>
              <td className="pr-2 font-mono">{e.src_ip || ""}</td><td className="pr-2 font-mono">{e.dst_ip ? `${e.dst_ip}${e.dst_port ? ":" + e.dst_port : ""}` : e.dst_port || ""}</td>
              <td className="pr-2">{e.username || ""}</td><td className="pr-2">{e.event_type || ""}</td><td className="pr-2">{e.outcome}</td>
              <td className="max-w-xs truncate" title={e.message || ""}>{e.message || ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {ids.length > shown.length && <p className="mt-1 text-xs text-slate-500">Showing {shown.length} of {ids.length} evidence events (all IDs are stored with the detection).</p>}
    </div>
  );
}

function Detection({ d, datasetId }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded border border-slate-800 bg-slate-950/40 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={d.severity} /><span className="font-medium">{d.rule_name}</span>
        <span className="font-mono text-xs text-slate-500">{d.rule_id}</span>
        <button onClick={() => setOpen(!open)} className="ml-auto text-xs text-sky-400 hover:underline">{open ? "Hide details" : "Why did this fire?"}</button>
      </div>
      <p className="mt-2 text-sm text-slate-300">{d.reasoning}</p>
      {open && (
        <div className="mt-3 space-y-3 text-sm">
          <div className="grid gap-3 md:grid-cols-2">
            <div><div className="mb-1 text-xs uppercase text-slate-400">Rule threshold</div><pre className="overflow-x-auto rounded bg-slate-900 p-2 text-xs">{JSON.stringify(d.threshold, null, 1)}</pre></div>
            <div><div className="mb-1 text-xs uppercase text-slate-400">Observed</div><pre className="overflow-x-auto rounded bg-slate-900 p-2 text-xs">{JSON.stringify(d.observed, null, 1)}</pre></div>
          </div>
          <div>
            <div className="mb-1 text-xs uppercase text-slate-400">Severity calculation</div>
            <ol className="space-y-1 text-xs">{d.severity_calculation.map((s, i) => <li key={i}><SeverityBadge severity={s.severity} /> <span className="text-slate-400">{s.step}:</span> {s.reason}</li>)}</ol>
          </div>
          {d.mitre_hints.length > 0 && <div className="text-xs text-slate-400">MITRE ATT&amp;CK hints: {d.mitre_hints.join(" | ")}</div>}
          <Evidence datasetId={datasetId} ids={d.evidence_event_ids} />
        </div>
      )}
    </div>
  );
}

function Chat({ id }) {
  const [msgs, setMsgs] = useState([]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const end = useRef(null);
  useEffect(() => { end.current?.scrollIntoView({ behavior: "smooth" }); }, [msgs]);

  async function send(text) {
    const question = (text ?? q).trim();
    if (!question || busy) return;
    setErr(null); setBusy(true); setQ("");
    const history = msgs.map(({ role, content }) => ({ role, content }));
    setMsgs((m) => [...m, { role: "user", content: question }]);
    try {
      const r = await post(`/incidents/${id}/chat`, { question, history: history.slice(-10) });
      setMsgs((m) => [...m, { role: "assistant", content: r.answer, mode: r.mode, note: r.note }]);
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }

  return (
    <Card title="Ask the assistant">
      <div className="mb-3 flex flex-wrap gap-2">
        {["Why this severity?", "What is the evidence?", "Could this be a false positive?", "What should I do next?"].map((s) => (
          <button key={s} onClick={() => send(s)} disabled={busy} className="rounded-full border border-slate-700 px-3 py-1 text-xs hover:bg-slate-800 disabled:opacity-50">{s}</button>
        ))}
      </div>
      <div className="max-h-80 space-y-3 overflow-y-auto">
        {msgs.map((m, i) => (
          <div key={i} className={m.role === "user" ? "text-right" : ""}>
            <div className={`inline-block max-w-[90%] whitespace-pre-wrap rounded-lg px-3 py-2 text-left text-sm ${m.role === "user" ? "bg-sky-600/30" : "bg-slate-800"}`}>{m.content}</div>
            {m.role === "assistant" && <div className="mt-1 text-xs text-slate-500"><ModeBadge mode={m.mode} /> {m.note}</div>}
          </div>
        ))}
        {busy && <div className="text-xs text-slate-400">Thinking...</div>}
        <div ref={end} />
      </div>
      <ErrorBox message={err} />
      <form onSubmit={(e) => { e.preventDefault(); send(); }} className="mt-3 flex gap-2">
        <input value={q} onChange={(e) => setQ(e.target.value)} maxLength={1000} placeholder="Ask about this incident..." className="flex-1 rounded border border-slate-700 bg-slate-900 px-3 py-2 text-sm" />
        <Btn type="submit" disabled={busy || !q.trim()}>Send</Btn>
      </form>
    </Card>
  );
}

export default function IncidentDetail() {
  const { id } = useParams();
  const { data: inc, error, loading, reload } = useLoad(() => get(`/incidents/${id}`), [id]);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState(null);
  const [note, setNote] = useState("");

  async function act(name, fn) {
    setBusy(name); setErr(null);
    try { await fn(); reload(); } catch (e) { setErr(errMsg(e)); } finally { setBusy(""); }
  }

  async function download(rep) {
    try {
      const r = await api.get(`/incidents/${id}/reports/${rep.id}/download`, { responseType: "blob" });
      const url = URL.createObjectURL(r.data);
      const a = document.createElement("a");
      a.href = url; a.download = `INC-${String(id).padStart(4, "0")}-report.${rep.format}`; a.click();
      URL.revokeObjectURL(url);
    } catch (e) { setErr(errMsg(e)); }
  }

  if (loading && !inc) return <Spinner />;
  if (error) return <div className="space-y-3"><ErrorBox message={errMsg(error)} onRetry={reload} /><Link to="/incidents" className="text-sky-400 underline">Back to incidents</Link></div>;
  const a = inc.analysis;

  return (
    <div className="space-y-5">
      <Link to="/incidents" className="text-sm text-sky-400 hover:underline">&larr; Incidents</Link>
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-bold">{inc.public_id}</h1>
        <SeverityBadge severity={inc.severity} /><StatusBadge status={inc.status} /><span className="text-slate-400">{inc.category}</span>
        <div className="ml-auto flex items-center gap-2">
          <label className="text-xs text-slate-400">Status</label>
          <select value={inc.status} disabled={!!busy} onChange={(e) => act("status", () => patch(`/incidents/${id}/status`, { status: e.target.value }))}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm">
            {STATUSES.map((s) => <option key={s}>{s}</option>)}
          </select>
        </div>
      </div>
      <p className="text-slate-300">{inc.description}</p>
      <ErrorBox message={err} />

      <Card title="AI analysis" right={
        <div className="flex items-center gap-2"><ModeBadge mode={inc.analysis_mode} />
          <Btn variant="ghost" disabled={!!busy} onClick={() => act("analyze", () => post(`/incidents/${id}/analyze`))}>{busy === "analyze" ? "Analysing..." : a ? "Re-run analysis" : "Run analysis"}</Btn></div>}>
        {!a ? <p className="text-sm text-slate-400">No analysis yet. Run analysis to retrieve threat intelligence and generate an explanation.</p> : (
          <div className="space-y-4 text-sm">
            <p className="text-base font-medium">{a.summary}</p>
            <div><h3 className="mb-1 text-xs uppercase text-slate-400">What happened</h3><p className="text-slate-300">{a.what_happened}</p></div>
            <div><h3 className="mb-1 text-xs uppercase text-slate-400">Assessment (confidence: {a.confidence})</h3><p className="text-slate-300">{a.attack_assessment}</p></div>
            <div className="grid gap-4 md:grid-cols-2">
              <div><h3 className="mb-1 text-xs uppercase text-slate-400">Key evidence</h3><List items={a.key_evidence} /></div>
              <div><h3 className="mb-1 text-xs uppercase text-slate-400">False-positive considerations</h3><List items={a.false_positive_considerations} /></div>
            </div>
            <div><h3 className="mb-1 text-xs uppercase text-slate-400">Recommended response</h3><List items={a.recommended_actions} ordered /></div>
            {a.mitre_techniques?.length > 0 && <div className="flex flex-wrap gap-2">{a.mitre_techniques.map((t) => <span key={t} className="rounded bg-slate-800 px-2 py-0.5 text-xs">{t}</span>)}</div>}
          </div>
        )}
      </Card>

      {inc.retrieved_sources?.length > 0 && (
        <Card title="Threat intelligence retrieved (RAG)">
          <ul className="space-y-2 text-sm">
            {inc.retrieved_sources.map((s, i) => (
              <li key={i} className="rounded border border-slate-800 p-2">
                <div className="flex justify-between"><span className="font-medium">{s.title} <span className="text-slate-400">/ {s.section}</span></span><span className="text-xs text-slate-500">relevance {s.score}</span></div>
                <p className="mt-1 text-xs text-slate-400">{s.snippet.slice(0, 260)}{s.snippet.length > 260 ? "..." : ""}</p>
                <div className="mt-1 font-mono text-xs text-slate-600">{s.source}</div>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Card title={`Detections (${inc.detections.length}) - deterministic rule engine`}>
        <div className="space-y-3">{inc.detections.map((d) => <Detection key={d.id} d={d} datasetId={inc.dataset_id} />)}</div>
      </Card>

      <Chat id={id} />

      <div className="grid gap-5 lg:grid-cols-2">
        <Card title="Analyst notes">
          <form onSubmit={(e) => { e.preventDefault(); if (note.trim()) act("note", async () => { await post(`/incidents/${id}/notes`, { note }); setNote(""); }); }} className="mb-3 space-y-2">
            <textarea value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} rows={3} placeholder="Add an investigation note..." className="w-full rounded border border-slate-700 bg-slate-900 px-3 py-2 text-sm" />
            <Btn type="submit" disabled={!!busy || !note.trim()}>Add note</Btn>
          </form>
          <ul className="space-y-2 text-sm">
            {inc.notes.length === 0 && <li className="text-slate-500">No notes yet.</li>}
            {[...inc.notes].reverse().map((n) => <li key={n.id} className="rounded bg-slate-950/50 p-2"><div className="text-xs text-slate-500">{n.author} - {fmt(n.created_at)}</div><div className="whitespace-pre-wrap">{n.note}</div></li>)}
          </ul>
        </Card>
        <div className="space-y-5">
          <Card title="Reports">
            <div className="mb-3 flex gap-2">
              <Btn variant="ghost" disabled={!!busy} onClick={() => act("md", () => post(`/incidents/${id}/reports`, null, { format: "md" }))}>Generate Markdown</Btn>
              <Btn variant="ghost" disabled={!!busy} onClick={() => act("pdf", () => post(`/incidents/${id}/reports`, null, { format: "pdf" }))}>Generate PDF</Btn>
            </div>
            <ul className="space-y-1 text-sm">
              {inc.reports.length === 0 && <li className="text-slate-500">No reports generated.</li>}
              {[...inc.reports].reverse().map((r) => (
                <li key={r.id} className="flex items-center justify-between">
                  <span>{r.format.toUpperCase()} - {fmt(r.generated_at)}</span>
                  <button onClick={() => download(r)} className="text-sky-400 hover:underline">Download</button>
                </li>
              ))}
            </ul>
          </Card>
          <Card title="Status history">
            <ul className="space-y-1 text-sm">
              {inc.status_history.map((h) => <li key={h.id} className="text-slate-300"><span className="text-xs text-slate-500">{fmt(h.changed_at)}</span> {h.from_status || "-"} &rarr; <b>{h.to_status}</b></li>)}
            </ul>
          </Card>
        </div>
      </div>
      <p className="text-xs text-slate-600">API: {apiBase}</p>
    </div>
  );
}
