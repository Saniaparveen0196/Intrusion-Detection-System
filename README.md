# 🛡️ AI Intrusion Detection System (IDS)

An AI-powered Intrusion Detection System (IDS) that monitors live network traffic, extracts CICIDS2017 flow features, classifies traffic using a Deep Learning model, and displays real-time detections through a modern web dashboard.

---

# 🚀 Features

- Real-time packet capturing using Scapy
- Automatic flow generation
- CICIDS2017 feature extraction
- Deep Learning based intrusion detection
- Detects Benign and Attack traffic
- Live monitoring dashboard
- Automatic dashboard updates
- CSV file prediction
- Confidence score for every prediction
- SQLite database for storing detections
- REST API using Flask
- Modern Next.js frontend

---

# 🛠 Tech Stack

## Backend

- Python
- Flask
- Flask-CORS
- Flask-SQLAlchemy
- TensorFlow / Keras
- Scapy
- Pandas
- NumPy
- Scikit-learn
- Joblib

## Frontend

- Next.js
- React
- TypeScript
- Tailwind CSS

## Database

- SQLite

---

# 📂 Project Structure

```
AI-Intrusion-Detection-System
│
├── capture/
│   ├── packet_sniffer.py
│   ├── flow.py
│   └── cicids_features.py
│
├── database/
│   ├── db.py
│   ├── models.py
│   └── ids.db
│
├── detection/
│   └── predictor.py
│
├── frontend/
│   ├── app/
│   ├── components/
│   ├── services/
│   ├── styles/
│   └── package.json
│
├── model/
│   ├── ids_model.keras
│   ├── scaler.pkl
│   └── label_encoder.pkl
│
├── utils/
│   └── model_loader.py
│
├── uploads/
│
├── app.py
├── config.py
├── requirements.txt
└── README.md
```

---

# ⚙ Installation

## 1. Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/AI-Intrusion-Detection-System.git
```

```bash
cd AI-Intrusion-Detection-System
```

---

## 2. Create Virtual Environment

Windows

```bash
python -m venv venv
```

Activate

```bash
venv\Scripts\activate
```

Linux/macOS

```bash
python3 -m venv venv
source venv/bin/activate
```

---

## 3. Install Python Dependencies

```bash
pip install -r requirements.txt
```

---

## 4. Install Frontend Dependencies

```bash
cd frontend
```

```bash
npm install
```

Return to project root

```bash
cd ..
```

---

# ▶ Running the Project

The project consists of three parts that should run simultaneously.

---

## Step 1: Start Flask Backend

```bash
python app.py
```

Backend runs at

```
http://127.0.0.1:5000
```

---

## Step 2: Start Next.js Frontend

Open another terminal.

```bash
cd frontend
```

```bash
npm run dev
```

Frontend runs at

```
http://localhost:3000
```

---

## Step 3: Start Live Packet Sniffer

Open another terminal.

```bash
python -m capture.packet_sniffer
```

The packet sniffer will

- Capture live packets
- Build network flows
- Extract CICIDS2017 features
- Predict attacks using the AI model
- Store predictions in SQLite
- Automatically update the dashboard

> **Note:** On Windows, run the terminal as **Administrator** to allow Scapy to capture network packets.

---

# 🌐 API Endpoints

## Check Backend Status

```
GET /
```

Example Response

```json
{
    "message":"IDS Backend Running"
}
```

---

## Dashboard API

```
GET /api/dashboard
```

Returns

- Total Flows
- Attack Count
- Benign Count
- Latest Detections

---

## CSV Prediction

```
POST /predict
```

Upload a network traffic CSV file for prediction.

---

# 📊 Dashboard

The dashboard displays

- Total Flows
- Total Attacks
- Benign Traffic
- System Status
- Latest Network Detections
- Source IP Address
- Destination IP Address
- Protocol
- Prediction
- Confidence Score
- Timestamp

The dashboard refreshes automatically to show new detections.

---

# 🧠 AI Model

The IDS uses a Deep Learning model trained on the **CICIDS2017** dataset.

Model files

```
ids_model.keras
```

Scaler

```
scaler.pkl
```

Label Encoder

```
label_encoder.pkl
```

---

# 📁 Database

SQLite is used for storing all detections.

```
database/ids.db
```

Each detection stores

- Source IP
- Destination IP
- Protocol
- Prediction
- Confidence
- Status
- Timestamp

---

# 📸 Screenshots

## Dashboard

<img width="1876" height="922" alt="Screenshot 2026-07-13 232237" src="https://github.com/user-attachments/assets/9f90a596-041a-4e09-8348-e5e2b293c6e4" />


---


---

# 📚 Dataset

This project uses the **CICIDS2017** dataset for training and evaluation.

---



# 📄 License

This project is developed for educational and research purposes.
