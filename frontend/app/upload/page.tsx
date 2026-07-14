"use client";

import { useState } from "react";

export default function UploadPage() {
  const [file, setFile] = useState<File | null>(null);
  const [message, setMessage] = useState("");

  const uploadFile = async () => {
    if (!file) return;

    const formData = new FormData();
    formData.append("file", file);

    const res = await fetch("http://127.0.0.1:5000/predict", {
      method: "POST",
      body: formData,
    });

    if (res.ok) {
      setMessage("✅ Prediction completed successfully.");
    } else {
      setMessage("❌ Upload failed.");
    }
  };

  return (
    <div>
      <h1 className="text-3xl font-bold mb-8">Upload CSV</h1>

      <div className="bg-white p-8 rounded-xl shadow w:500px">

        <input
          type="file"
          accept=".csv"
          onChange={(e) => setFile(e.target.files?.[0] || null)}
        />

        <button
          onClick={uploadFile}
          className="mt-6 bg-blue-600 text-white px-6 py-3 rounded-lg"
        >
          Upload
        </button>

        <p className="mt-5">{message}</p>

      </div>
    </div>
  );
}