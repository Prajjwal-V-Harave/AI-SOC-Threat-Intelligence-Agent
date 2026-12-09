import { useEffect, useState } from "react";

export const SEV = {
  Critical: "bg-red-500/15 text-red-300 ring-red-500/40",
  High: "bg-orange-500/15 text-orange-300 ring-orange-500/40",
  Medium: "bg-yellow-500/15 text-yellow-200 ring-yellow-500/40",
  Low: "bg-sky-500/15 text-sky-300 ring-sky-500/40",
};
export const SEV_COLOR = { Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#38bdf8" };

export function SeverityBadge({ severity }) {
  return <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold ring-1 ${SEV[severity] || ""}`}>{severity}</span>;
}

const STATUS = {
  Open: "bg-rose-500/10 text-rose-300 ring-rose-500/30",
  Investigating: "bg-amber-500/10 text-amber-300 ring-amber-500/30",
  Resolved: "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30",
  "False Positive": "bg-slate-500/20 text-slate-300 ring-slate-500/30",
};
export function StatusBadge({ status }) {
  return <span className={`inline-block rounded px-2 py-0.5 text-xs ring-1 ${STATUS[status] || ""}`}>{status}</span>;
}

export function ModeBadge({ mode }) {
  if (!mode) return <span className="text-xs text-slate-500">not analysed</span>;
  const real = mode === "gemini";
  return (
    <span className={`inline-block rounded px-2 py-0.5 text-xs font-medium ring-1 ${real ? "bg-violet-500/15 text-violet-300 ring-violet-500/40" : "bg-slate-500/20 text-slate-300 ring-slate-500/40"}`}>
      {real ? "Gemini" : "MOCK (offline)"}
    </span>
  );
}

export function Card({ title, right, children, className = "" }) {
  return (
    <section className={`rounded-lg border border-slate-800 bg-slate-900/70 ${className}`}>
      {(title || right) && (
        <header className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
          <h2 className="text-sm font-semibold tracking-wide text-slate-200">{title}</h2>
          {right}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function ErrorBox({ message, onRetry }) {
  if (!message) return null;
  return (
    <div className="rounded border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-200">
      {message} {onRetry && <button onClick={onRetry} className="ml-2 underline">Retry</button>}
    </div>
  );
}

export function Spinner({ label = "Loading..." }) {
  return <div className="py-8 text-center text-sm text-slate-400">{label}</div>;
}

export function Btn({ children, variant = "primary", className = "", ...p }) {
  const v = {
    primary: "bg-sky-600 hover:bg-sky-500 text-white",
    ghost: "border border-slate-700 hover:bg-slate-800 text-slate-200",
    danger: "border border-red-500/50 text-red-300 hover:bg-red-500/10",
  }[variant];
  return (
    <button {...p} className={`rounded px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50 ${v} ${className}`}>
      {children}
    </button>
  );
}

export function fmt(ts) {
  if (!ts) return "-";
  const d = new Date(ts);
  return isNaN(d) ? ts : d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

/** Simple async loader hook: { data, error, loading, reload } */
export function useLoad(fn, deps) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const [n, setN] = useState(0);
  useEffect(() => {
    let alive = true;
    setState((s) => ({ ...s, loading: true, error: null }));
    fn().then(
      (data) => alive && setState({ data, error: null, loading: false }),
      (e) => alive && setState({ data: null, error: e, loading: false })
    );
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, n]);
  return { ...state, reload: () => setN((x) => x + 1) };
}
