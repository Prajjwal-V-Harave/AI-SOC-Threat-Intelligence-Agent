import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { del, errMsg, get, post } from "../api";
import { Btn, Card, ErrorBox, Spinner, fmt, useLoad } from "../components/ui.jsx";

const INPUT = "rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm";

function Events({ ds }) {
  const [f, setF] = useState({ q: "", outcome: "", order: "asc" });
  const [page, setPage] = useState(1);
  const { data, error, loading } = useLoad(
    () => get(`/logs/datasets/${ds.id}/events`, { ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)), page, page_size: 25 }),
    [ds.id, f.q, f.outcome, f.order, page]
  );
  const set = (k) => (e) => { setPage(1); setF({ ...f, [k]: e.target.value }); };
  return (
    <Card title={`Events: ${ds.name}`}>
      <div className="mb-3 flex flex-wrap gap-2">
        <input value={f.q} onChange={set("q")} maxLength={100} placeholder="Search IP, user, host, message..." className={`${INPUT} w-64`} />
        <select value={f.outcome} onChange={set("outcome")} className={INPUT}>
          <option value="">Any outcome</option>{["success", "failure", "allow", "deny", "other"].map((o) => <option key={o}>{o}</option>)}
        </select>
        <select value={f.order} onChange={set("order")} className={INPUT}><option value="asc">Oldest first</option><option value="desc">Newest first</option></select>
      </div>
      <ErrorBox message={error && errMsg(error)} />
      {loading && !data ? <Spinner /> : data && (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-left text-slate-400"><tr><th className="pb-1">ID</th><th>Time</th><th>Src</th><th>Dst</th><th>Proto</th><th>User</th><th>Host</th><th>Type</th><th>Outcome</th><th>Message</th></tr></thead>
              <tbody>
                {data.items.map((e) => (
                  <tr key={e.id} className="border-t border-slate-800">
                    <td className="py-1 pr-2 font-mono">{e.id}</td><td className="pr-2 whitespace-nowrap">{fmt(e.timestamp)}</td>
                    <td className="pr-2 font-mono">{e.src_ip || ""}</td><td className="pr-2 font-mono">{e.dst_ip ? `${e.dst_ip}${e.dst_port ? ":" + e.dst_port : ""}` : e.dst_port || ""}</td>
                    <td className="pr-2">{e.protocol || ""}</td><td className="pr-2">{e.username || ""}</td><td className="pr-2">{e.host || ""}</td>
                    <td className="pr-2">{e.event_type || ""}</td><td className="pr-2">{e.outcome}</td><td className="max-w-xs truncate" title={e.message || ""}>{e.message || ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-3 flex items-center justify-between text-sm text-slate-400">
            <span>{data.total} event(s)</span>
            <span className="flex items-center gap-2">
              <Btn variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Prev</Btn>Page {data.page} / {data.pages}
              <Btn variant="ghost" disabled={page >= data.pages} onClick={() => setPage(page + 1)}>Next</Btn>
            </span>
          </div>
        </>
      )}
    </Card>
  );
}

export default function Datasets() {
  const { data, error, loading, reload } = useLoad(() => get("/logs/datasets"), []);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const [selected, setSelected] = useState(null);
  const [logType, setLogType] = useState("auto");
  const fileRef = useRef(null);

  async function run(name, fn) {
    setBusy(name); setErr(null); setMsg(null);
    try { await fn(); reload(); } catch (e) { setErr(errMsg(e)); } finally { setBusy(""); }
  }

  const upload = () => {
    const file = fileRef.current?.files?.[0];
    if (!file) return setErr("Choose a CSV or JSON file first.");
    const form = new FormData();
    form.append("file", file); form.append("log_type", logType);
    return run("upload", async () => {
      const r = await post("/logs/upload", form);
      setMsg(r.message + (r.rejected_rows ? ` (${r.rejected_rows} rows rejected: ${r.rejection_samples.map((s) => `row ${s.row} ${s.reason}`).slice(0, 3).join("; ")})` : ""));
      fileRef.current.value = "";
    });
  };
  const detect = (ds) => run(`detect${ds.id}`, async () => {
    const r = await post(`/detections/run/${ds.id}`);
    setMsg(`${ds.name}: scanned ${r.events_scanned} events, ${r.new_detections} new detection(s), ${r.new_incidents} new incident(s).`);
  });
  const remove = (ds) => window.confirm(`Delete "${ds.name}" and all its events, detections and incidents?`) &&
    run(`del${ds.id}`, async () => { await del(`/logs/datasets/${ds.id}`); if (selected?.id === ds.id) setSelected(null); });

  return (
    <div className="space-y-5">
      <h1 className="text-2xl font-bold">Logs &amp; Datasets</h1>
      <Card title="Ingest logs">
        <div className="flex flex-wrap items-center gap-3">
          <input ref={fileRef} type="file" accept=".csv,.json,.jsonl,.ndjson" className="text-sm" />
          <select value={logType} onChange={(e) => setLogType(e.target.value)} className={INPUT}>
            {["auto", "auth", "firewall", "network", "system"].map((t) => <option key={t}>{t}</option>)}
          </select>
          <Btn onClick={upload} disabled={!!busy}>{busy === "upload" ? "Uploading..." : "Upload"}</Btn>
          <span className="text-slate-600">or</span>
          <Btn variant="ghost" disabled={!!busy} onClick={() => run("demo", async () => { const r = await post("/logs/demo"); setMsg(`Demo data: ${r.created_count} new, ${r.existing_count} already loaded.`); })}>
            {busy === "demo" ? "Loading..." : "Load demo datasets"}
          </Btn>
        </div>
        <p className="mt-2 text-xs text-slate-500">CSV or JSON, up to the server's size limit. Identical files are never imported twice.</p>
      </Card>
      <ErrorBox message={err || (error && errMsg(error))} />
      {msg && <div className="rounded border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-sm text-emerald-200">{msg}</div>}

      <Card title="Datasets">
        {loading && !data ? <Spinner /> : data?.length === 0 ? <p className="text-sm text-slate-400">No datasets yet. Upload a file or load the demo datasets.</p> : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-slate-400"><tr><th className="pb-2">Name</th><th>Type</th><th>Events</th><th>Rejected</th><th>Time range</th><th></th></tr></thead>
            <tbody>
              {data?.map((ds) => (
                <tr key={ds.id} className="border-t border-slate-800">
                  <td className="py-2 pr-3">{ds.name}{ds.is_demo && <span className="ml-2 rounded bg-slate-800 px-1.5 text-xs">demo</span>}</td>
                  <td className="pr-3">{ds.log_type}</td><td className="pr-3">{ds.event_count}</td><td className="pr-3">{ds.rejected_rows}</td>
                  <td className="whitespace-nowrap pr-3 text-xs text-slate-400">{fmt(ds.first_event_at)} - {fmt(ds.last_event_at)?.slice(11)}</td>
                  <td className="space-x-2 whitespace-nowrap text-right">
                    <Btn variant="ghost" onClick={() => setSelected(ds)}>Events</Btn>
                    <Btn disabled={!!busy} onClick={() => detect(ds)}>{busy === `detect${ds.id}` ? "Running..." : "Run detection"}</Btn>
                    <Btn variant="danger" disabled={!!busy} onClick={() => remove(ds)}>Delete</Btn>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="mt-3 text-right text-sm"><Link to="/incidents" className="text-sky-400 hover:underline">View incidents &rarr;</Link></div>
      </Card>
      {selected && <Events key={selected.id} ds={selected} />}
    </div>
  );
}
