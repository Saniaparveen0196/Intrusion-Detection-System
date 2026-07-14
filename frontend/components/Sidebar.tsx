"use client";

import Link from "next/link";

export default function Sidebar() {
  return (
    <div className="w-64 h-screen bg-slate-900 text-white fixed left-0 top-0 p-6">

      <h1 className="text-2xl font-bold mb-10">
        🛡 IDS
      </h1>

      <nav className="space-y-4">

        <Link href="/" className="block hover:text-cyan-400">
          Dashboard
        </Link>

        <Link href="/monitor" className="block hover:text-cyan-400">
          Live Monitor
        </Link>

        <Link href="/upload" className="block hover:text-cyan-400">
          Upload CSV
        </Link>

        <Link href="/history" className="block hover:text-cyan-400">
          History
        </Link>

      </nav>

    </div>
  );
}