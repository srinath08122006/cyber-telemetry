# CyberShield AI — Intelligent Stalkerware & Suspicious Access Log Detector

**CyberShield AI** is an AI-assisted cybersecurity platform designed to audit Android devices for stalkerware, spyware, masquerading packages, and suspicious permissions creep. 

Built with a modern cyber-themed Streamlit dashboard and a decoupled FastAPI backend, this project is engineered as a high-fidelity final-year capstone or cybersecurity expo demonstration. It features live ADB device audits, a realistic simulation engine, Isolation Forest anomaly models with SHAP explanations, signed forensic reporting, and critical victim safety features.

---

## ⚖️ Ethics & Responsible Use Disclaimer

> [!WARNING]
> **Consent & Legality First**
> CyberShield AI is a forensic audit and privacy-preservation utility. It is designed **solely** to inspect devices that you own or are legally authorized to audit (e.g., your personal device or administering controls on a minor's device under your custody).
> 
> - **No Covert Surveillance**: This tool does **not** support or facilitate the surveillance of adults without their explicit, ongoing consent.
> - **Victim Privacy**: All calculations, logs, and database entries are stored **strictly locally** on the host machine. There is no cloud telemetry collection or external synchronization by default to protect the integrity of the victim's data.

---

## 🛠️ Tech Stack & Trade-offs

| Component | Technology | Rationale & Trade-offs |
| :--- | :--- | :--- |
| **Frontend** | Streamlit (Python) | **Pros**: Rapid dashboard construction, native support for Plotly charts, easy to deploy as a unified Python app.<br>**Cons**: Less design flexibility than a full React/Tailwind build. *Mitigated in CyberShield AI via custom CSS injection.* |
| **Backend** | FastAPI (Python 3.11+) | Decoupled REST layer. Allows future expansion to a native mobile app or CLI agent without rewriting core detection engines. |
| **Database** | SQLite + SQLAlchemy ORM | Zero-config out of the box (expo-friendly). ORM enables swapping to PostgreSQL by changing a single configuration line. |
| **Telemetry** | `adb` CLI + Simulator | Live device connection using Android Debug Bridge. Includes a robust mock client with preloaded profiles (Clean, Infected, Drift) so you can demo the tool even without a physical Android phone. |
| **Explainable AI**| Isolation Forest + SHAP | Isolation Forest maps multi-dimensional permission indicators to isolate outliers. SHAP (SHapley Additive exPlanations) highlights the exact drivers behind an anomaly. |
| **Reporting** | `fpdf2` | Generates high-quality PDFs containing SHA-256 data hashes to ensure chain-of-custody and prevent report tampering. |

---

## 📂 Project Structure

```
CyberShieldAI/
├── app.py                      # Streamlit entrypoint (UI Dashboard)
├── charts.py                   # Plotly interactive visualizations module
├── config.py                   # Environment and path configurations
├── utils.py                    # Hashing, encryption, and system auditing utilities
├── api/
│   ├── main.py                 # FastAPI backend server & APScheduler daemon
│   └── routes/
│       ├── auth.py             # User registration & caseworker JWT auth
│       ├── devices.py          # Pairing hardware and connected device query
│       ├── scans.py            # Executing detection pipelines & history
│       └── reports.py          # Generating & downloading forensic PDFs
├── core/
│   ├── explain.py              # Rule-based and optional LLM explanations
│   ├── recommendation_engine.py# Contextual security guidelines
│   ├── report_generator.py     # PDF construction with SHA-256 integrity signature
│   └── detectors/
│       ├── base.py             # Common Detector interface
│       ├── signature_detector.py # Signature matching (known spyware DB)
│       ├── permission_engine.py  # Permission combination risk heuristic
│       ├── disguise_detector.py  # System app mimicry detector
│       └── anomaly_detector.py   # Machine Learning Isolation Forest + SHAP
├── device/
│   ├── adb_client.py           # USB/Wi-Fi Android interface & simulation engine
│   └── diff_engine.py          # Day-to-day drift delta comparator
├── database/
│   ├── database.py             # SQLAlchemy engine connection manager
│   └── models.py               # SQLite Database schema mappings
├── data/
│   └── known_signatures.json   # Base signature database
├── tests/                      # pytest test suite
├── Dockerfile                  # Container definition
├── docker-compose.yml          # Multicontainer orchestration (API + Streamlit)
└── README.md                   # System documentation
```

---

## 🚀 Installation & Launch Guide

CyberShield AI supports **dual-execution modes**. By default, it operates in **REST API mode** (Streamlit connecting to FastAPI). If the FastAPI service is offline, the Streamlit app automatically falls back to **In-Process Mode** (loading the databases and detectors directly in-memory).

### Method A: Docker Compose (Recommended, Single Command)
Ensure you have Docker and Docker Compose installed:
```bash
# Clone the repository and navigate to root
cd "c:/Users/0812s/OneDrive/Ravi's One drive/OneDrive/Documents/project expo"

# Build and start both API and Streamlit containers
docker-compose up --build
```
- Streamlit Dashboard: http://localhost:8501
- FastAPI Docs: http://localhost:8000/docs

### Method B: Local Python Execution
1. **Install Python 3.11+**
2. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
3. **Run the FastAPI Server**:
   ```bash
   python api/main.py
   ```
4. **In a separate terminal, launch the Streamlit Interface**:
   ```bash
   streamlit run app.py
   ```
5. *(Optional)* Plug in an Android device via USB and enable USB Debugging to enable live scanning.

---

## 🎯 Guided Expo / Capstone Demonstration Script

Use these steps to demonstrate CyberShield AI's features to expo judges or observers:

### Scenario 1: The Safe Device
1. Open the dashboard at http://localhost:8501.
2. In the **Threat Scanner** panel, select **Samsung Galaxy S23 (SIMULATOR_CLEAN)**.
3. Check the safety consent box and click **Execute Vulnerability Audit**.
4. The system will return a **LOW** risk index (under 10%) and show green indicators. Look at the Flagged Threat Items; the section will be clear.

### Scenario 2: Stalkerware Detection & SHAP Explanations
1. Go to the scanner and select the **Google Pixel 7 Pro (SIMULATOR_INFECTED)** profile.
2. Trigger the scan.
3. The dashboard will instantly turn red with a **CRITICAL** risk index.
4. Scroll down to see **Flagged Threat Items**:
   - `com.mspy.android`: Flagged via **SignatureMatch** (recognized commercial stalkerware).
   - `com.android.settings.update` (System Update): Flagged via **FakeSystemApp** (masquerading sideloaded app).
   - `org.cossack.calc` (Advanced Calculator): Flagged via **AnomalyOutlier** (requests location, SMS, audio, accessibility, and background network).
5. Click **"Why was this flagged?"** on the Advanced Calculator: an interactive Plotly horizontal bar chart will display the **SHAP driver percentages**, showing that its request for Accessibility Service and SMS access are what triggered the AI's anomaly classification.

### Scenario 3: Permissions Drift Over Time
1. We want to show what happens as spyware creep occurs over several days.
2. In the scanner, select the Xiaomi Redmi Note 12 drift stages:
   - Scan **SIMULATOR_DRIFT_D1** (Day 1: baseline safe device).
   - Scan **SIMULATOR_DRIFT_D2** (Day 2: a standard utility app "Battery Saver Pro" is installed, requesting basic network flags).
   - Scan **SIMULATOR_DRIFT_D3** (Day 3: the app updates to request SMS, location, and startup permissions).
3. Go to the **Scan History & Drift** tab.
4. Select the device **Android Simulator (SIMULATOR_DRIFT_D3)**.
5. You will see a Plotly line graph plotting the risk score spike from Day 1 to Day 3.
6. Under **Drift Comparison Analyzer**, compare Day 3 with its baseline. The console will highlight the exact newly granted permissions in red, warning of **Suspicious Permission Creep**.

### Scenario 4: Victim Safety & Caseworker Forensics
1. Point out the floating **Quick Exit** button on the top-right. Click it or press `Esc`. The app will instantly redirect to MSN or Google, clearing the screen.
2. Point out the **Safety Net Support** tab with Domestic Violence Hotline links and safe recovery instructions.
3. Switch the sidebar access mode to **Advocate / Caseworker**.
4. Log in using username `admin` and password `cybershield2026`.
5. Access the **Forensic Audit Logs** tab to show that all scan triggers and report exports are cataloged locally for caseworker review.
6. Return to the scan page and export a PDF. Show the **SHA-256 data hash** stamped at the bottom of the page, demonstrating how the report can be legally verified as untampered if used in court proceedings.

---

## 🧪 Testing the Codebase
Verify all detectors and engines function correctly by running unit tests:
```bash
pytest -v tests/
```
To run tests with code coverage metrics:
```bash
pytest --cov=core --cov=device tests/
```
