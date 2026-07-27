"use client";

import { useEffect, useState } from "react";
const API = process.env.NEXT_PUBLIC_API_URL!;
export default function Monitor() {
  const [data, setData] = useState<any[]>([]);

  useEffect(() => {
    const load = () => {
      fetch(`${API}/api/dashboard`, {
        headers: {
          "X-API-Key": process.env.NEXT_PUBLIC_API_KEY!,
        },
      })
        .then((r) => r.json())
        .then((d) => setData(d.latest));
    };

    load();
    const timer = setInterval(load, 3000);

    return () => clearInterval(timer);
  }, []);

  return (
    <div>

      <h1 className="text-3xl font-bold mb-8">
        Live Network Monitor
      </h1>

      <div className="space-y-4">

        {data.map((item) => (

          <div
            key={item.id}
            className="bg-white rounded-xl shadow p-5"
          >
            <div><b>ID:</b> {item.id}</div>
            <div><b>Prediction:</b> {item.prediction}</div>
            <div><b>Confidence:</b> {item.confidence}%</div>
            <div>
              <b>Status:</b>{" "}
              <span
                className={
                  item.status === "Attack"
                    ? "text-red-600"
                    : "text-green-600"
                }
              >
                {item.status}
              </span>
            </div>
          </div>

        ))}

      </div>

    </div>
  );
}