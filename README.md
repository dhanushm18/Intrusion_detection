# Aether IDS: Intelligent Intrusion Detection System

An AI-powered, production-ready Network Intrusion Detection System (IDS) that uses machine learning to classify network anomalies and integrates an LLM Security Assistant for forensic explanation and threat response. Built around the NSL-KDD dataset, this system is ideal for cybersecurity portfolios, final-year presentations, and technical showcases.

---

## 🚀 Key Features

*   **Real-Time Threat Classification**: Upload network connection CSV logs to perform instantaneous classification (Safe vs. Attack) using a pre-trained **XGBoost Classifier** model.
*   **Dynamic SOC Analytics**: Interactive dashboard built with Chart.js showing:
    *   Threat vs. Safe traffic ratio (Doughnut).
    *   Incident breakdown by attack categories (DoS, Probe, R2L, U2R) (Bar).
    *   Protocol vectors (TCP, UDP, ICMP) (Polar Area).
    *   Threat ingress timeline trends (Line).
*   **Context-Aware AI Security Assistant**: An interactive green monospace terminal console powered by OpenAI's `gpt-4o-mini` model that:
    *   Analyzes selected packet log anomalies and explains why they were flagged.
    *   Explains safe traffic connections without generating false alarms.
    *   Provides interactive free-text questions support with context about the selected connection.
    *   Provides actionable infrastructure hardening policies.
*   **Dynamic Briefings & Auditing**:
    *   **AI CISO Briefing**: Summarizes overall upload statistics into a professional security paragraph.
    *   **Audit Export**: Download structured tabular **CSV reports** or executive **PDF reports** containing mitigation guides and threat lists.
*   **Locked Navigation Gateways**: Clean SPA dashboard layout that guides users through file uploads before unlocking analytics and threats tabs.

---

## 🛠️ Technology Stack

*   **Backend**: Flask (Python 3.13)
*   **Machine Learning**: Scikit-Learn, XGBoost, Joblib, Pandas, NumPy
*   **Frontend**: HTML5, Vanilla CSS3 (Custom Glassmorphism theme), JavaScript (ES6+), Bootstrap 5, FontAwesome 6, Chart.js
*   **AI Engine**: OpenAI API (`gpt-4o-mini`)
*   **Reporting**: FPDF2 (PDF Report Generator)

---

## 📂 Project Structure

```text
├── app.py                      # Flask Application Server (Inference & AI endpoints)
├── prepare_preprocessor.py     # Fits and caches StandardScaler and LabelEncoders
├── xgb_model.joblib            # Pre-trained XGBoost Classifier model
├── preprocessors.joblib        # Cached scaler and categorical label encoders
├── sample_network_traffic.csv  # Auto-generated 100-packet test file
├── requirements.txt            # Python dependencies
├── pyproject.toml              # Project configuration (uv-compatible)
├── templates/
│   └── index.html              # Modern, glassmorphic dark-theme SPA UI
└── static/
    ├── css/
    │   └── style.css           # Glowing cybersecurity styling & animations
    └── js/
        └── app.js              # Chart rendering, form inputs, & terminal animation
```

---

## 📊 Preprocessing & Model Pipeline

The pre-trained model is fit on a subset of the **NSL-KDD dataset**, leveraging the top 15 features selected by `SelectKBest` mutual information classif:

1.  `duration`
2.  `protocol_type` (LabelEncoded)
3.  `service` (LabelEncoded)
4.  `flag` (LabelEncoded)
5.  `src_bytes`
6.  `dst_bytes`
7.  `wrong_fragment`
8.  `hot`
9.  `logged_in`
10. `num_compromised`
11. `count`
12. `srv_count`
13. `serror_rate`
14. `srv_serror_rate`
15. `rerror_rate`

---

## 💻 Installation & Setup

### Prerequisites
Make sure you have Python 3.13+ installed.

### Step 1: Clone and Enter Directory
```bash
git clone https://github.com/dhanushm18/Intrusion_detection.git
cd Intrusion_detection
```

### Step 2: Initialize Virtual Environment
Using `uv` (recommended):
```bash
uv venv
.venv\Scripts\activate
```
Or standard Python:
```bash
python -m venv .venv
source .venv/bin/activate  # On Linux/macOS
.venv\Scripts\activate     # On Windows
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Configure OpenAI API Key
Create a `.env` file in the root directory and add your OpenAI key:
```env
OPENAI_API_KEY=sk-proj-your-actual-api-key-here
```

### Step 5: Cache Preprocessors
Generate the encoder/scaler cache file from `KDDTrain+.txt` (assumes the training text file is in the root directory):
```bash
python prepare_preprocessor.py
```

### Step 6: Start the Server
Launch the Flask development server:
```bash
python app.py
```

Access the dashboard in your web browser at:
👉 **`http://127.0.0.1:5000`**

---

## 🔍 How to Test
1.  Open the web interface.
2.  Download the auto-generated `sample_network_traffic.csv` file from your root workspace folder.
3.  Drag and drop or browse to upload it.
4.  Watch the metrics update and click on any row in the **Threat Logs** tab to ask the **AI Security Assistant** questions!
