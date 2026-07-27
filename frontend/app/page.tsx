"use client";

import { useEffect, useState } from "react";
const API = process.env.NEXT_PUBLIC_API_URL!;
interface Detection {
  id: number;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  prediction: string;
  confidence: number;
  status: string;
  timestamp: string;
}

interface DashboardData {
  total: number;
  attacks: number;
  benign: number;
  latest: Detection[];
}

const isAttack = (status: string) => status?.toLowerCase() === "attack";

function timeAgo(ts: string) {
  if (!ts) return "—";
  const diff = Date.now() - new Date(ts).getTime();
  const s = Math.floor(diff / 1000);
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  return `${h}h ago`;
}

function ShieldIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" className={className}>
      <path
        d="M12 3l7 3v5.5c0 4.6-3 8.4-7 9.5-4-1.1-7-4.9-7-9.5V6l7-3z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path d="M9 12l2 2 4-4" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function AlertIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" className={className}>
      <path d="M12 4L3 20h18L12 4z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M12 10v4" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="12" cy="17" r="0.9" fill="currentColor" />
    </svg>
  );
}

function CheckIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" className={className}>
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="1.6" />
      <path d="M8 12.5l2.5 2.5L16 9" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function ActivityIcon({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" className={className}>
      <path d="M3 12h4l2-7 4 14 2-7h6" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function Dashboard() {
  const [data, setData] = useState<DashboardData>({
    total: 0,
    attacks: 0,
    benign: 0,
    latest: [],
  });
  const [loading, setLoading] = useState(true);
  const [connected, setConnected] = useState(true);
  const [clock, setClock] = useState<string>("");

  const loadDashboard = async () => {
    try {
      const res = await fetch(`${API}/api/dashboard`, {
        headers: {
          "X-API-Key": process.env.NEXT_PUBLIC_API_KEY!,
        },
      });
      if (!res.ok) throw new Error("bad response");
      const json = await res.json();
      setData(json);
      setConnected(true);
    } catch (err) {
      console.log(err);
      setConnected(false);
    }
    setLoading(false);
  };

  useEffect(() => {
    loadDashboard();
    const interval = setInterval(loadDashboard, 3000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    const tick = () =>
      setClock(
        new Date().toLocaleTimeString("en-US", {
          hour12: false,
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        })
      );
    tick();
    const t = setInterval(tick, 1000);
    return () => clearInterval(t);
  }, []);

  const detectionRate = data.total > 0 ? ((data.attacks / data.total) * 100).toFixed(1) : "0.0";

  return (
    <div className="min-h-screen bg-[#0A0D12] text-[#D7DCE3] font-sans">
      <style jsx global>{`
        @keyframes sweep {
          0% { box-shadow: 0 0 0 0 rgba(45, 212, 191, 0.45); }
          70% { box-shadow: 0 0 0 10px rgba(45, 212, 191, 0); }
          100% { box-shadow: 0 0 0 0 rgba(45, 212, 191, 0); }
        }
        @keyframes sweep-red {
          0% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.45); }
          70% { box-shadow: 0 0 0 10px rgba(239, 68, 68, 0); }
          100% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
        }
        .pulse-dot { animation: sweep 2s infinite; }
        .pulse-dot-red { animation: sweep-red 1.6s infinite; }
        .mono { font-family: "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace; }
      `}</style>

      {/* Top bar */}
      <div className="border-b border-[#1B212B] bg-[#0D1117]">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <ShieldIcon className="w-7 h-7 text-[#2DD4BF]" />
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-white">
                Network Intrusion Detection System
              </h1>
              <p className="text-xs text-[#5B6472] mono mt-0.5">
                MLP CLASSIFIER &middot; CICIDS2017 / NSL-KDD &middot; REAL-TIME FLOW ANALYSIS
              </p>
            </div>
          </div>

          <div className="flex items-center gap-5">
            <div className="text-right hidden sm:block">
              <div className="text-xs text-[#5B6472] mono">LOCAL TIME</div>
              <div className="text-sm mono text-[#D7DCE3]">{clock || "--:--:--"}</div>
            </div>
            <div className="flex items-center gap-2 rounded-full border border-[#1B212B] bg-[#12181F] px-3 py-1.5">
              <span
                className={`relative inline-block w-2 h-2 rounded-full ${
                  connected ? "bg-[#2DD4BF] pulse-dot" : "bg-[#EF4444] pulse-dot-red"
                }`}
              />
              <span className="text-xs mono font-medium">
                {connected ? "MONITORING" : "DISCONNECTED"}
              </span>
            </div>
          </div>
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-6 py-8">
        {/* KPI row */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-lg border border-[#1B212B] bg-[#0D1117] p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs uppercase tracking-wider text-[#5B6472]">Total Flows</span>
              <ActivityIcon className="w-4 h-4 text-[#5B6472]" />
            </div>
            <div className="mono text-4xl font-semibold text-white mt-3">
              {data.total.toLocaleString()}
            </div>
            <div className="text-xs text-[#5B6472] mt-1">analyzed since session start</div>
          </div>

          <div className="rounded-lg border border-[#3A1B1F] bg-[#160D0E] p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs uppercase tracking-wider text-[#E5877E]">Threats Detected</span>
              <AlertIcon className="w-4 h-4 text-[#EF4444]" />
            </div>
            <div className="mono text-4xl font-semibold text-[#EF4444] mt-3">
              {data.attacks.toLocaleString()}
            </div>
            <div className="text-xs text-[#8A5A56] mt-1">{detectionRate}% of total traffic</div>
          </div>

          <div className="rounded-lg border border-[#173B2A] bg-[#0D1712] p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs uppercase tracking-wider text-[#7FD8AA]">Benign Traffic</span>
              <CheckIcon className="w-4 h-4 text-[#10B981]" />
            </div>
            <div className="mono text-4xl font-semibold text-[#10B981] mt-3">
              {data.benign.toLocaleString()}
            </div>
            <div className="text-xs text-[#5B8A73] mt-1">classified as normal</div>
          </div>

          <div className="rounded-lg border border-[#1B212B] bg-[#0D1117] p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs uppercase tracking-wider text-[#5B6472]">Detection Rate</span>
              <ShieldIcon className="w-4 h-4 text-[#5B6472]" />
            </div>
            <div className="mono text-4xl font-semibold text-white mt-3">{detectionRate}%</div>
            <div className="w-full h-1.5 rounded-full bg-[#1B212B] mt-3 overflow-hidden">
              <div
                className="h-full bg-linear-to-r from-[#2DD4BF] to-[#EF4444]"
                style={{ width: `${Math.min(Number(detectionRate), 100)}%` }}
              />
            </div>
          </div>
        </div>

        {/* System info strip */}
        <div className="rounded-lg border border-[#1B212B] bg-[#0D1117] mt-6 px-6 py-3 flex flex-wrap gap-x-8 gap-y-2 text-xs mono text-[#5B6472]">
          <span><span className="text-[#5B6472]">MODEL</span> <span className="text-[#D7DCE3] ml-1">MLP (Softmax)</span></span>
          <span><span className="text-[#5B6472]">BACKEND</span> <span className="text-[#D7DCE3] ml-1">Flask API</span></span>
          <span><span className="text-[#5B6472]">FRONTEND</span> <span className="text-[#D7DCE3] ml-1">Next.js</span></span>
          <span><span className="text-[#5B6472]">STORE</span> <span className="text-[#D7DCE3] ml-1">SQLite</span></span>
          <span><span className="text-[#5B6472]">VERSION</span> <span className="text-[#D7DCE3] ml-1">1.0</span></span>
          <span className="ml-auto flex items-center gap-1.5">
            <span className={`w-1.5 h-1.5 rounded-full ${connected ? "bg-[#2DD4BF]" : "bg-[#EF4444]"}`} />
            <span className="text-[#D7DCE3]">{connected ? "Pipeline healthy" : "Pipeline unreachable"}</span>
          </span>
        </div>

        {/* Detections table */}
        <div className="rounded-lg border border-[#1B212B] bg-[#0D1117] mt-6 overflow-hidden">
          <div className="flex items-center justify-between px-6 py-4 border-b border-[#1B212B]">
            <h2 className="text-sm font-semibold text-white tracking-tight">Live Detection Feed</h2>
            <span className="text-xs text-[#5B6472] mono">auto-refresh · 3s</span>
          </div>

          {loading ? (
            <div className="p-12 text-center text-sm text-[#5B6472] mono">loading flow data...</div>
          ) : data.latest.length === 0 ? (
            <div className="p-12 text-center">
              <p className="text-sm text-[#D7DCE3]">No detections yet</p>
              <p className="text-xs text-[#5B6472] mt-1">Waiting for traffic from the capture pipeline</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs uppercase tracking-wider text-[#5B6472] border-b border-[#1B212B]">
                    <th className="px-6 py-3 font-medium">ID</th>
                    <th className="px-6 py-3 font-medium">Source</th>
                    <th className="px-6 py-3 font-medium">Destination</th>
                    <th className="px-6 py-3 font-medium">Protocol</th>
                    <th className="px-6 py-3 font-medium">Prediction</th>
                    <th className="px-6 py-3 font-medium">Confidence</th>
                    <th className="px-6 py-3 font-medium">Time</th>
                    <th className="px-6 py-3 font-medium text-right">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {data.latest.map((row) => {
                    const attack = isAttack(row.status);
                    return (
                      <tr
                        key={row.id}
                        className={`border-b border-[#161B22] hover:bg-[#12181F] transition-colors ${
                          attack ? "border-l-2 border-l-[#EF4444]" : "border-l-2 border-l-transparent"
                        }`}
                      >
                        <td className="px-6 py-3 mono text-[#5B6472]">#{row.id}</td>
                        <td className="px-6 py-3 mono text-[#D7DCE3]">{row.source_ip}</td>
                        <td className="px-6 py-3 mono text-[#D7DCE3]">{row.destination_ip}</td>
                        <td className="px-6 py-3">
                          <span className="text-xs mono px-2 py-0.5 rounded bg-[#161B22] border border-[#1B212B] text-[#8B96A5]">
                            {row.protocol}
                          </span>
                        </td>
                        <td className="px-6 py-3">
                          <span className={attack ? "text-[#EF4444]" : "text-[#8B96A5]"}>{row.prediction}</span>
                        </td>
                        <td className="px-6 py-3 mono text-[#D7DCE3]">{row.confidence.toFixed(2)}%</td>
                        <td className="px-6 py-3 text-xs text-[#5B6472]">{timeAgo(row.timestamp)}</td>
                        <td className="px-6 py-3 text-right">
                          {attack ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#EF4444] bg-[#2A1113] border border-[#3A1B1F] px-2.5 py-1 rounded-full">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#EF4444]" />
                              Attack
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#10B981] bg-[#0F1F17] border border-[#173B2A] px-2.5 py-1 rounded-full">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#10B981]" />
                              Benign
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="text-center text-xs text-[#3E4552] mt-8 mono">
          AI Intrusion Detection System &middot; Flask &middot; Next.js &middot; TensorFlow &middot; SQLite
        </div>
      </div>
    </div>
  );
}