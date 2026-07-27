"use client";

import { useEffect, useState } from "react";
const API = process.env.NEXT_PUBLIC_API_URL!;
console.log("API =", API);
export default function History() {
  const [rows, setRows] = useState<any[]>([]);

  useEffect(() => {
    fetch(`${API}/api/dashboard`, {
      headers: {
        "X-API-Key": process.env.NEXT_PUBLIC_API_KEY!,
      },
    })
      .then((r) => r.json())
      .then((d) => setRows(d.latest));
  }, []);

  return (
    <div>

      <h1 className="text-3xl font-bold mb-8">
        Detection History
      </h1>

      <table className="w-full bg-white shadow rounded">

        <thead>

          <tr>

            <th>ID</th>

            <th>Prediction</th>

            <th>Confidence</th>

            <th>Status</th>

          </tr>

        </thead>

        <tbody>

          {rows.map((r) => (

            <tr key={r.id} className="text-center border-b">

              <td>{r.id}</td>

              <td>{r.prediction}</td>

              <td>{r.confidence}%</td>

              <td>{r.status}</td>

            </tr>

          ))}

        </tbody>

      </table>

    </div>
  );
}