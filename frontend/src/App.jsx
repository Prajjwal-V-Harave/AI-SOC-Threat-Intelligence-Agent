import { NavLink, Route, Routes } from "react-router-dom";
import Dashboard from "./pages/Dashboard.jsx";
import Incidents from "./pages/Incidents.jsx";
import IncidentDetail from "./pages/IncidentDetail.jsx";
import Datasets from "./pages/Datasets.jsx";
import { get } from "./api";
import { ModeBadge, useLoad } from "./components/ui.jsx";

const nav = [
  ["/", "Dashboard"],
  ["/incidents", "Incidents"],
  ["/logs", "Logs & Datasets"],
];

export default function App() {
  const health = useLoad(() => get("/health"), []);
  return (
    <div className="flex min-h-screen">
      <aside className="w-56 shrink-0 border-r border-slate-800 bg-slate-900 p-4">
        <div className="mb-6">
          <div className="text-lg font-bold text-sky-400">SOC Agent</div>
          <div className="text-xs text-slate-400">Threat Intelligence Platform</div>
        </div>
        <nav className="space-y-1">
          {nav.map(([to, label]) => (
            <NavLink key={to} to={to} end={to === "/"}
              className={({ isActive }) => `block rounded px-3 py-2 text-sm ${isActive ? "bg-sky-600/20 text-sky-300" : "text-slate-300 hover:bg-slate-800"}`}>
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="mt-8 space-y-2 text-xs text-slate-400">
          <div>AI mode: {health.data ? <ModeBadge mode={health.data.analysis_mode} /> : "..."}</div>
          <div>Backend: {health.error ? <span className="text-red-400">offline</span> : health.data ? <span className="text-emerald-400">{health.data.status}</span> : "..."}</div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 p-6">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/incidents/:id" element={<IncidentDetail />} />
          <Route path="/logs" element={<Datasets />} />
          <Route path="*" element={<div className="text-slate-400">Page not found.</div>} />
        </Routes>
      </main>
    </div>
  );
}
