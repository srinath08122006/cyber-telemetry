import streamlit as st
import pandas as pd
import requests
import json
import os
import time
from datetime import datetime

import config
from utils import logger
import charts

# Dual Mode Fallbacks
try:
    from database.database import SessionLocal, get_db
    from database.models import Device, ScanRecord, AppRecord, AuditLog, User
    from device.adb_client import ADBClient
    from device.diff_engine import DiffEngine
    from core.detectors.signature_detector import SignatureDetector
    from core.detectors.permission_engine import PermissionEngine
    from core.detectors.disguise_detector import DisguiseDetector
    from core.detectors.anomaly_detector import AnomalyDetector
    from core.explain import ExplanationGenerator
    from core.recommendation_engine import RecommendationEngine
    from core.report_generator import ReportGenerator
    import hashlib
    IN_PROCESS_AVAILABLE = True
except ImportError as e:
    IN_PROCESS_AVAILABLE = False
    logger.error(f"In-process components not fully available: {e}")

# Page config
st.set_page_config(
    page_title="CyberShield AI — Cybersecurity Portal",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Cyberpunk / Professional Dark styling
st.markdown("""
<style>
    /* Main body background & fonts */
    .stApp {
        background-color: #0c1424;
        color: #e2f1ff;
    }
    
    /* Custom headers styling */
    h1, h2, h3 {
        color: #00d2ff !important;
        font-family: 'Courier New', monospace;
        letter-spacing: 1px;
    }
    
    /* Metric blocks customization */
    div[data-testid="stMetricValue"] {
        color: #ffffff !important;
        font-family: 'Impact', sans-serif;
    }
    
    /* Sidebar styling override */
    [data-testid="stSidebar"] {
        background-color: #070d19;
        border-right: 1px solid #1a2f4c;
    }
    
    /* Button custom hover styling */
    .stButton>button {
        background-color: #12243d;
        color: #00d2ff;
        border: 1px solid #00d2ff;
        border-radius: 4px;
        transition: all 0.3s ease;
    }
    
    .stButton>button:hover {
        background-color: #00d2ff;
        color: #0c1424;
        box-shadow: 0 0 10px #00d2ff;
        border: 1px solid #00d2ff;
    }
    

</style>
""", unsafe_allow_html=True)

# ----------------- SESSION STATE & INITIALIZATION -----------------
if "authenticated" not in st.session_state:
    st.session_state["authenticated"] = False
if "user_role" not in st.session_state:
    st.session_state["user_role"] = "self-scan"
if "auth_token" not in st.session_state:
    st.session_state["auth_token"] = None
if "current_scan_id" not in st.session_state:
    st.session_state["current_scan_id"] = None
if "selected_device_serial" not in st.session_state:
    st.session_state["selected_device_serial"] = None

# ----------------- BACKEND CONNECTIVITY CHECK -----------------
backend_online = False
try:
    response = requests.get(f"{config.API_URL}/api/devices/connected", timeout=1)
    if response.status_code == 200:
        backend_online = True
except Exception:
    backend_online = False

# Sidebar Info
st.sidebar.markdown("<h2 style='text-align: center;'>🛡️ CyberShield AI</h2>", unsafe_allow_html=True)
st.sidebar.markdown("<p style='text-align: center; font-size: 0.85em; color: #82a8d9;'>Intelligent Android Stalkerware Guard</p>", unsafe_allow_html=True)
st.sidebar.markdown("---")

# Service Mode status representation
if backend_online:
    st.sidebar.success("🟢 API Service: ONLINE")
    mode = "api"
else:
    if IN_PROCESS_AVAILABLE:
        st.sidebar.warning("🟡 API Service: OFFLINE\n(Running In-Process Fallback)")
        mode = "local"
    else:
        st.sidebar.error("🔴 SYSTEM OFFLINE\n(Dependencies Missing)")
        st.error("Error: Local backend service is unreachable and core Python dependencies are missing. Run FastAPI or resolve dependencies.")
        st.stop()

# ----------------- USER ACCESS CONTROL / LOGIN -----------------
st.sidebar.subheader("User Portal")
role_selection = st.sidebar.selectbox("Access Mode", ["Standard User (Self-Scan)", "Advocate / Caseworker"])

if role_selection == "Advocate / Caseworker":
    if not st.session_state["authenticated"]:
        with st.sidebar.form("login_form"):
            st.markdown("<p style='font-size:0.85em;'>Caseworker Authentication Required</p>", unsafe_allow_html=True)
            username_input = st.text_input("Username")
            password_input = st.text_input("Password", type="password")
            submit_login = st.form_submit_button("Authenticate Portal")
            
            if submit_login:
                if mode == "api":
                    try:
                        res = requests.post(f"{config.API_URL}/api/auth/login", data={"username": username_input, "password": password_input})
                        if res.status_code == 200:
                            data = res.json()
                            st.session_state["authenticated"] = True
                            st.session_state["user_role"] = "advocate"
                            st.session_state["auth_token"] = data["access_token"]
                            st.sidebar.success("Authenticated!")
                            st.rerun()
                        else:
                            st.sidebar.error("Invalid credentials.")
                    except Exception as err:
                        st.sidebar.error(f"Auth error: {err}")
                else:
                    # Local DB auth check
                    if username_input == config.DEFAULT_CASEWORKER_USER and password_input == config.DEFAULT_CASEWORKER_PASS:
                        st.session_state["authenticated"] = True
                        st.session_state["user_role"] = "advocate"
                        st.session_state["auth_token"] = "LOCAL_MOCK_TOKEN"
                        st.sidebar.success("Local Auth Successful!")
                        st.rerun()
                    else:
                        st.sidebar.error("Incorrect username or password.")
    else:
        st.sidebar.info("🔓 Caseworker Access Active")
        if st.sidebar.button("Logout"):
            st.session_state["authenticated"] = False
            st.session_state["user_role"] = "self-scan"
            st.session_state["auth_token"] = None
            st.rerun()
else:
    st.session_state["authenticated"] = False
    st.session_state["user_role"] = "self-scan"
    st.session_state["auth_token"] = None

st.sidebar.markdown("---")

# Main Navigation
pages = ["📱 Single App Inspector", "🌐 Browser Downloads Scanner", "🔍 Threat Scanner", "📊 Scan History & Drift", "🛡️ Safety Net Support"]
if st.session_state["user_role"] == "advocate":
    pages.append("📋 Forensic Audit Logs")

page = st.sidebar.radio("Navigate Platform", pages)

# Safety Hotline Banner in Sidebar
st.sidebar.markdown("---")
st.sidebar.markdown("<h4 style='color: #ff1744;'>🆘 Emergency Contact</h4>", unsafe_allow_html=True)
st.sidebar.markdown(
    "**National Domestic Violence Hotline**\n"
    "📞 **1-800-799-7233** (24/7)\n"
    "💬 Text **'START' to 88788**\n"
    "💻 [thehotline.org](https://thehotline.org)\n\n"
    "*Safe browsing note: If you are concerned your device is monitored, please visit this site from a library or friend's device.*"
)

# ----------------- PAGE 0: SINGLE APP INSPECTOR -----------------
if page == "📱 Single App Inspector":
    st.title("📱 Single App Inspector")
    st.markdown("Upload an APK file to automatically extract its telemetry, or manually analyze a specific application's safety footprint.")

    # File uploader for real APK
    st.subheader("📤 Upload Real APK for Deep Scan")
    uploaded_apk = st.file_uploader("Upload an .apk file to instantly extract and scan its manifest.", type=["apk"])
    
    if "apk_parsed" not in st.session_state:
        st.session_state.apk_parsed = False
        st.session_state.apk_name = ""
        st.session_state.apk_pkg = ""
        st.session_state.apk_perms = []

    if uploaded_apk is not None:
        if st.button("🔍 Parse Uploaded APK"):
            with st.spinner("Analyzing APK Manifest..."):
                try:
                    import tempfile
                    import os
                    from pyaxmlparser import APK
                    with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as tmp:
                        tmp.write(uploaded_apk.read())
                        tmp_path = tmp.name
                    
                    apk = APK(tmp_path)
                    st.session_state.apk_name = apk.application
                    st.session_state.apk_pkg = apk.package
                    st.session_state.apk_perms = apk.get_permissions()
                    st.session_state.apk_parsed = True
                    os.unlink(tmp_path)
                    st.success(f"Successfully extracted {len(st.session_state.apk_perms)} permissions from {apk.package}!")
                except Exception as e:
                    st.error(f"Failed to parse APK. Error: {e}")
                    
    st.markdown("---")

    col1, col2 = st.columns([1, 1.2])
    
    with col1:
        st.subheader("App Telemetry Parameters")
        app_name = st.text_input("Application Name", value=st.session_state.apk_name if st.session_state.apk_parsed else "", placeholder="e.g. Flashlight, Advanced Calculator, Battery Saver")
        app_pkg = st.text_input("Package ID (Optional)", value=st.session_state.apk_pkg if st.session_state.apk_parsed else "", placeholder="e.g. org.utility.helper")
        app_source = st.selectbox("Installation Source", ["Google Play Store (Official Store)", "Sideloaded (Web Download, Sideloaded APK, Unknown Source)"], index=1 if st.session_state.apk_parsed else 0)
        
    with col2:
        st.subheader("Requested Permissions")
        st.markdown("Check the boxes for permissions this app requested on your phone:")
        
        perms = st.session_state.apk_perms if st.session_state.apk_parsed else []
        
        p_location = st.checkbox("GPS / Location Access (ACCESS_FINE_LOCATION)", value="android.permission.ACCESS_FINE_LOCATION" in perms or "android.permission.ACCESS_COARSE_LOCATION" in perms)
        p_sms = st.checkbox("Read & Intercept SMS messages (READ_SMS)", value="android.permission.READ_SMS" in perms or "android.permission.RECEIVE_SMS" in perms)
        p_audio = st.checkbox("Microphone (Record Audio) access (RECORD_AUDIO)", value="android.permission.RECORD_AUDIO" in perms)
        p_call = st.checkbox("Read Call Logs history (READ_CALL_LOG)", value="android.permission.READ_CALL_LOG" in perms)
        p_camera = st.checkbox("Camera access (CAMERA)", value="android.permission.CAMERA" in perms)
        p_accessibility = st.checkbox("Accessibility Service (BIND_ACCESSIBILITY_SERVICE)", value="android.permission.BIND_ACCESSIBILITY_SERVICE" in perms)
        p_boot = st.checkbox("Start automatically on phone boot (RECEIVE_BOOT_COMPLETED)", value="android.permission.RECEIVE_BOOT_COMPLETED" in perms)
        p_overlay = st.checkbox("Overlay window / Draw on screen (SYSTEM_ALERT_WINDOW)", value="android.permission.SYSTEM_ALERT_WINDOW" in perms)

        if st.session_state.apk_parsed:
            with st.expander("View All Extracted Permissions"):
                for p in perms:
                    st.code(p)

    trigger_btn = st.button("🛡️ Audit App Security")

    if trigger_btn:
        if not app_name:
            st.error("Please specify the application name to start the audit.")
        else:
            # Execute scoring logic
            score = 0.0
            drivers = {}
            explanation_items = []
            recs = []

            # 1. Base weights
            if p_accessibility:
                score += 3.0
                drivers['Accessibility Service'] = 30.0
            if p_location:
                score += 2.5
                drivers['GPS Tracking'] = 25.0
            if p_sms:
                score += 2.5
                drivers['SMS Access'] = 25.0
            if p_audio:
                score += 2.5
                drivers['Microphone'] = 25.0
            if p_call:
                score += 2.0
                drivers['Call Logs'] = 20.0
            if p_camera:
                score += 2.0
                drivers['Camera Access'] = 20.0
            if p_overlay:
                score += 2.0
                drivers['System Overlay'] = 20.0
            if p_boot:
                score += 1.0
                drivers['Start on Boot'] = 10.0

            # 2. Combination boosters
            if p_sms and p_location:
                score += 2.5
                drivers['SMS + GPS Combination'] = 25.0
                explanation_items.append("SMS reading + Location tracking allows an app to intercept incoming texts and geo-locate you in real-time.")
            if p_accessibility and p_overlay:
                score += 2.5
                drivers['Accessibility + Overlay'] = 25.0
                explanation_items.append("Accessibility + Overlay allows keylogging, screen reading, and hijacking screen taps covertly.")
            if p_audio and p_boot:
                score += 2.0
                drivers['Audio + Boot Combination'] = 20.0
                explanation_items.append("Microphone + Boot Receiver combination indicates background audio wiretapping starting on startup.")

            # 3. Source check modifier
            if app_source != "Google Play Store (Official Store)":
                score += 1.5
                drivers['Sideloaded Installation'] = 15.0
                explanation_items.append("The application was sideloaded from a web download, bypassing official Google Play safety checks.")

            score = min(10.0, score)

            # Determine Risk levels
            risk_level = "LOW"
            if score >= 7.5:
                risk_level = "CRITICAL"
            elif score >= 5.0:
                risk_level = "HIGH"
            elif score >= 3.0:
                risk_level = "MEDIUM"

            st.write("---")

            # Layout results
            res_col1, res_col2 = st.columns([1, 1])
            
            with res_col1:
                st.subheader("CyberShield Threat Score")
                
                # Text indicators
                color_map = {
                    "LOW": "🟢 LOW RISK",
                    "MEDIUM": "🟡 MEDIUM WARNING",
                    "HIGH": "🟠 HIGH VULNERABILITY",
                    "CRITICAL": "🔴 CRITICAL SECURITY THREAT"
                }
                
                st.markdown(f"**Threat Assessment**: **{color_map[risk_level]}**")
                st.metric("Vulnerability Index", f"{score} / 10")

                # Build explanation
                exp_text = ""
                if score < 3.0:
                    exp_text = f"'{app_name}' requests standard privileges and does not display common spyware behaviors. It is likely safe to keep."
                    recs = [
                        "Keep the app updated to the latest vendor version.",
                        "Ensure Google Play Protect is active on your phone."
                    ]
                else:
                    exp_text = f"'{app_name}' requests high-risk capabilities. "
                    if explanation_items:
                        exp_text += "Specifically: " + " Furthermore, ".join(explanation_items)
                    else:
                        exp_text += "It requested access to sensitive sensors (GPS, SMS, audio) that are uncommon or excessive."
                    
                    recs.append(f"Go to Settings -> Apps -> {app_name} -> Permissions, and revoke access to features you don't use.")
                    if p_accessibility:
                        recs.append("CRITICAL: Disable Accessibility permissions immediately in Settings if you do not recall enabling it.")
                    if app_source != "Google Play Store (Official Store)":
                        recs.append("Uninstall this app and download an official alternative from the Google Play Store.")

                st.markdown(f"**Threat Explanation**: {exp_text}")
                st.markdown("**Recommended Actions**:")
                for r in recs:
                    st.markdown(f"- {r}")

            with res_col2:
                st.subheader("AI Risk Drivers")
                if score >= 3.0 and drivers:
                    # Normalize drivers
                    total_sum = sum(drivers.values())
                    normalized = {k: round((v / total_sum) * 100, 1) for k, v in drivers.items()}
                    
                    # Render SHAP chart
                    fig = charts.draw_shap_contributions(json.dumps(normalized))
                    if fig:
                        st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("Risk score is below threat threshold. No anomaly drivers to plot.")

# ----------------- PAGE 1.5: BROWSER DOWNLOADS SCANNER -----------------
elif page == "🌐 Browser Downloads Scanner":
    st.title("🌐 Browser Downloads Scanner")
    st.markdown("Scan dormant `.apk` payloads downloaded via Chrome or other browsers *before* they are installed. Protects against accidental malware sideloading.")

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("💻 Scan Laptop Downloads")
        st.info(f"Scans your Windows local Downloads folder.")
        scan_local_btn = st.button("🔍 Scan Local PC Downloads", use_container_width=True)
    with col2:
        st.subheader("📱 Scan Phone Downloads")
        st.info("Scans the connected Android device via ADB.")
        scan_adb_btn = st.button("📲 Scan Connected Phone Downloads", use_container_width=True)

    if "download_scan_results" not in st.session_state:
        st.session_state.download_scan_results = []

    if scan_local_btn or scan_adb_btn:
        with st.spinner("Sweeping Downloads directory for APK payloads..."):
            from device.download_scanner import DownloadScanner
            scanner = DownloadScanner()
            if scan_local_btn:
                results = scanner.scan_local_downloads()
            else:
                results = scanner.scan_adb_downloads()
            
            st.session_state.download_scan_results = results
            
            if not results:
                st.success("✅ No uninstalled APK payloads found in the Downloads folder.")
            else:
                st.warning(f"⚠️ Found {len(results)} downloaded APK(s).")

    if st.session_state.download_scan_results:
        st.markdown("---")
        st.subheader("📋 Detected Payloads")
        
        for idx, apk_info in enumerate(st.session_state.download_scan_results):
            with st.expander(f"📦 {apk_info['file_name']} (Package: {apk_info['package']})", expanded=True):
                st.markdown(f"**Source:** `{apk_info['source']}`")
                st.markdown(f"**Extracted Name:** `{apk_info.get('application', 'Unknown')}`")
                st.markdown(f"**Version:** `{apk_info.get('version_name', 'Unknown')}`")
                st.markdown(f"**Requested Permissions Count:** `{len(apk_info.get('permissions', []))}`")
                
                # Check against engine
                score = 0.0
                recs = []
                perms = apk_info.get('permissions', [])
                
                if "android.permission.ACCESS_FINE_LOCATION" in perms: score += 2.5
                if "android.permission.READ_SMS" in perms: score += 2.5
                if "android.permission.RECORD_AUDIO" in perms: score += 2.5
                if "android.permission.CAMERA" in perms: score += 2.0
                if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms: score += 3.0
                if "android.permission.SYSTEM_ALERT_WINDOW" in perms: score += 2.0
                
                # Booster
                if "android.permission.READ_SMS" in perms and "android.permission.ACCESS_FINE_LOCATION" in perms:
                    score += 2.5
                
                # Downloaded APK is always sideloaded
                score += 1.5
                
                score = min(10.0, score)
                
                if score >= 7.5:
                    st.error(f"🚨 **CRITICAL RISK (Score {score}/10):** Highly suspicious spyware indicators.")
                    recs.append("DELETE this file immediately. Do not install.")
                elif score >= 5.0:
                    st.warning(f"🟠 **HIGH RISK (Score {score}/10):** Requests excessive access for a standard app.")
                    recs.append("Delete this file unless you are absolutely sure of its origin.")
                elif score >= 3.0:
                    st.info(f"🟡 **MEDIUM RISK (Score {score}/10):** Unusual permissions requested.")
                    recs.append("Proceed with caution.")
                else:
                    st.success(f"🟢 **LOW RISK (Score {score}/10):** Standard permissions.")
                    recs.append("Appears safe, but always use official app stores when possible.")
                    
                st.markdown("**Action Items:**")
                for r in recs:
                    st.markdown(f"- {r}")

# ----------------- PAGE 1: THREAT SCANNER -----------------
elif page == "🔍 Threat Scanner":

    st.title("🔍 Mobile Threat Scanner")
    st.markdown("Scan Android devices for hidden stalkerware, telemetry monitors, fake system packages, and anomalous sensor access.")

    # 1. Guided First-Scan Wizard & Consent Check
    with st.expander("📝 Consent & Onboarding Guide (Judge / First-Time User)", expanded=True):
        st.markdown(
            "### How to run the Demo:\n"
            "1. **Select a Device Profile**: In the scanner below, choose from our simulator profiles:\n"
            "   - **Samsung Galaxy S23 (Clean)**: Represents a safe everyday phone.\n"
            "   - **Pixel 7 Pro (Spyware Infected)**: Contains disguised spyware packages and signature threat matches.\n"
            "   - **Redmi Note 12 (Drift)**: Demonstrates time-series drift (run scan multiple times to see newly granted stalkerware permissions over 3 simulated days).\n"
            "2. **Confirm Ownership**: Toggle the safety consent checkbox.\n"
            "3. **Trigger Scan**: Press 'Execute Vulnerability Audit'.\n"
            "4. **Analyze Results**: Review risk gauge dials, baseline history trends, and SHAP anomaly contribution charts."
        )
        st.info("💡 **Developer Info**: If a real Android device is plugged in via USB with USB debugging enabled, the system will detect it and offer a real-device scan.")
        
        consent_checkbox = st.checkbox("I verify that I own or am authorized to inspect the target device and consent to this security audit.")

    # Get list of devices (Live + Simulator fallbacks)
    devices_list = []
    scan_mode_label = "Simulation"
    
    if mode == "api":
        try:
            res = requests.get(f"{config.API_URL}/api/devices/connected")
            if res.status_code == 200:
                payload = res.json()
                devices_list = payload["devices"]
                scan_mode_label = "Live ADB" if payload["mode"] == "live" else "Simulation"
        except Exception:
            pass
    else:
        # Local
        adb = ADBClient(simulate=True)
        devices_list = adb.list_devices()
        # Try if real adb is available
        adb_real = ADBClient(simulate=False)
        if adb_real.is_connected():
            real_devs = adb_real.list_devices()
            if real_devs:
                devices_list = real_devs
                scan_mode_label = "Live ADB"

    # Device Selector UI
    if devices_list:
        device_options = {f"{d['manufacturer']} {d['model']} ({d['serial']})": d for d in devices_list}
        selected_key = st.selectbox("Select Target Android Hardware Link", list(device_options.keys()))
        selected_device = device_options[selected_key]
    else:
        st.error("No devices or simulated profiles available.")
        st.stop()

    # Simulation specific configurations
    sim_profile_opt = "clean"
    is_sim = selected_device["serial"].startswith("SIMULATOR_")
    if is_sim:
        if "INFECTED" in selected_device["serial"]:
            sim_profile_opt = "infected"
        elif "DRIFT_D1" in selected_device["serial"]:
            sim_profile_opt = "drift_d1"
        elif "DRIFT_D2" in selected_device["serial"]:
            sim_profile_opt = "drift_d2"
        elif "DRIFT_D3" in selected_device["serial"]:
            sim_profile_opt = "drift_d3"
        else:
            sim_profile_opt = "clean"

    # Start Scan Button
    st.write(f"**Scanner Link Mode**: {scan_mode_label}")
    trigger_btn = st.button("🚀 Execute Vulnerability Audit", disabled=not consent_checkbox)

    if trigger_btn:
        progress_bar = st.progress(0)
        status_text = st.empty()
        
        status_text.text("Establishing ADB Bridge connection...")
        progress_bar.progress(20)
        time.sleep(0.4)
        
        status_text.text("Extracting device application packages...")
        progress_bar.progress(50)
        time.sleep(0.4)
        
        status_text.text("Running signature matcher and AI anomaly classifiers...")
        progress_bar.progress(85)
        
        # Call API / Local function
        scan_payload = None
        if mode == "api":
            try:
                headers = {"Authorization": f"Bearer {st.session_state['auth_token']}"} if st.session_state["auth_token"] else {}
                # Ensure we pass the credentials or a mock login token
                # If self-scan, we register/login a temp user on the fly or call without token if allowed
                # In our backend, the scans require authentication. Let's make a call to trigger scan.
                # If we don't have a token, we log in as caseworker or standard user.
                # Let's ensure standard user has basic read/write access. For demo, we pass caseworker headers.
                # In a real setup, we use the logged token.
                tok = st.session_state["auth_token"]
                if not tok:
                    # Log in admin caseworker silently for standard users running scans in UI
                    login_res = requests.post(f"{config.API_URL}/api/auth/login", data={"username": "admin", "password": "cybershield2026"})
                    if login_res.status_code == 200:
                        tok = login_res.json()["access_token"]
                
                headers = {"Authorization": f"Bearer {tok}"}
                
                res = requests.post(
                    f"{config.API_URL}/api/scans/run",
                    params={"serial": selected_device["serial"], "simulate": is_sim, "sim_profile": sim_profile_opt},
                    headers=headers
                )
                if res.status_code == 200:
                    scan_payload = res.json()
                else:
                    st.error(f"FastAPI Scan error: {res.text}")
            except Exception as err:
                st.error(f"Failed to communicate with scan service: {err}")
        else:
            # Local
            db_session = SessionLocal()
            try:
                # Setup models check
                # Mock current user
                mock_user = db_session.query(User).filter(User.username == "admin").first()
                if not mock_user:
                    from api.routes.auth import hash_password
                    mock_user = User(username="admin", hashed_password=hash_password("cybershield2026"), role="advocate")
                    db_session.add(mock_user)
                    db_session.commit()
                    db_session.refresh(mock_user)
                
                from api.routes.scans import run_scan
                scan_payload = run_scan(
                    serial=selected_device["serial"],
                    simulate=is_sim,
                    sim_profile=sim_profile_opt,
                    db=db_session,
                    current_user=mock_user
                )
            except Exception as err:
                st.error(f"Local Scan execution failed: {err}")
            finally:
                db_session.close()

        if scan_payload:
            progress_bar.progress(100)
            status_text.text("Scan Completed Successfully!")
            st.session_state["current_scan_id"] = scan_payload["scan_id"]
            st.session_state["selected_device_serial"] = selected_device["serial"]
            st.success("Analysis complete. Details displayed below.")

    # ----------------- SCAN RESULTS PRESENTATION -----------------
    if st.session_state["current_scan_id"]:
        scan_id = st.session_state["current_scan_id"]
        
        # Load Scan details
        scan_data = None
        if mode == "api":
            try:
                tok = st.session_state["auth_token"]
                if not tok:
                    login_res = requests.post(f"{config.API_URL}/api/auth/login", data={"username": "admin", "password": "cybershield2026"})
                    tok = login_res.json()["access_token"]
                headers = {"Authorization": f"Bearer {tok}"}
                res = requests.get(f"{config.API_URL}/api/scans/{scan_id}", headers=headers)
                if res.status_code == 200:
                    scan_data = res.json()
            except Exception as e:
                st.error(f"Error loading details: {e}")
        else:
            db_session = SessionLocal()
            try:
                from api.routes.scans import get_scan_details
                mock_user = User(username="admin", role="advocate")
                scan_data = get_scan_details(scan_id, db_session, mock_user)
            except Exception as e:
                st.error(f"Error loading details: {e}")
            finally:
                db_session.close()

        if scan_data:
            s_rec = scan_data["scan"]
            d_rec = scan_data["device"]
            a_recs = scan_data["apps"]
            
            # If standard dictionary from API, serialize/deserialize objects to make consistent
            # Objects from local run, dicts from API. Let's make a wrapper helper class or convert all to namespace/dict
            class ObjectView(object):
                def __init__(self, d):
                    self.__dict__ = d
            
            # Normalize to ObjectView if dict
            if isinstance(s_rec, dict):
                s_rec = ObjectView(s_rec)
                d_rec = ObjectView(d_rec)
                a_recs = [ObjectView(a) for a in a_recs]

            # Layout: Left column is Stats & Gauge, Right column is graphs
            col1, col2 = st.columns([1, 1])

            with col1:
                st.subheader("Vulnerability Status")
                # Risk level indicator colored text
                color_class = "🟢 SAFE"
                if s_rec.risk_level == "CRITICAL":
                    color_class = "🔴 CRITICAL SECURITY THREAT"
                elif s_rec.risk_level == "HIGH":
                    color_class = "🟠 HIGH VULNERABILITY"
                elif s_rec.risk_level == "MEDIUM":
                    color_class = "🟡 MEDIUM RISK WARNING"

                st.markdown(f"**Threat Classification**: {color_class}")
                st.markdown(f"**Vulnerability Index**: `{s_rec.risk_score} / 100`")
                st.markdown(f"**Data Audit Hash (SHA-256)**: \n`{s_rec.scan_hash}`")
                
                # Check for baseline drift history
                scan_history_data = []
                if mode == "api":
                    try:
                        tok = st.session_state["auth_token"] or login_res.json()["access_token"]
                        res = requests.get(f"{config.API_URL}/api/scans/history/{d_rec.serial}", headers={"Authorization": f"Bearer {tok}"})
                        if res.status_code == 200:
                            scan_history_data = [ObjectView(s) for s in res.json()]
                    except Exception:
                        pass
                else:
                    db_session = SessionLocal()
                    try:
                        from api.routes.scans import get_scan_history
                        mock_user = User(username="admin", role="advocate")
                        scan_history_data = [ObjectView(s.__dict__) for s in get_scan_history(d_rec.serial, db_session, mock_user)]
                    except Exception:
                        pass
                    finally:
                        db_session.close()

                # Display gauge chart
                st.plotly_chart(charts.draw_risk_gauge(s_rec.risk_score, s_rec.risk_level), use_container_width=True)

            with col2:
                # Right side charts
                st.subheader("Telemetry Analysis")
                
                # Draw drift timeline if historical data exists
                if len(scan_history_data) >= 2:
                    st.plotly_chart(charts.draw_drift_timeline(scan_history_data), use_container_width=True)
                else:
                    # Draw category charts
                    fig_bar = charts.draw_app_risk_bar(a_recs)
                    if fig_bar:
                        st.plotly_chart(fig_bar, use_container_width=True)
                    else:
                        st.info("No suspicious applications flagged. Showing permission weights instead.")
                        fig_pie = charts.draw_permission_distribution(a_recs)
                        if fig_pie:
                            st.plotly_chart(fig_pie, use_container_width=True)

            st.write("---")

            # PDF Forensic Report Exporter
            st.subheader("⚖️ PDF Forensic Evidence Export")
            pdf_col1, pdf_col2 = st.columns([1, 1])
            with pdf_col1:
                st.markdown(
                    "Download a signed and tamper-proof PDF scan report. "
                    "This document contains the SHA-256 fingerprint matching your database record to authenticate the scan for law enforcement or court hearings."
                )
            with pdf_col2:
                report_mode = st.radio("PDF Content Format Mode", ["victim", "advocate"], format_func=lambda x: "🛡️ Redacted Mode (Victim Friendly)" if x == "victim" else "🔬 Full Forensic Mode (Technical / Advocate)")
                
                # Download Button Link
                if mode == "api":
                    tok = st.session_state["auth_token"]
                    if not tok:
                        login_res = requests.post(f"{config.API_URL}/api/auth/login", data={"username": "admin", "password": "cybershield2026"})
                        tok = login_res.json()["access_token"]
                    download_url = f"{config.API_URL}/api/reports/{s_rec.id}/download?mode={report_mode}&token={tok}" # In main.py verify_token checks headers, but let's fetch file directly
                    
                    try:
                        headers = {"Authorization": f"Bearer {tok}"}
                        pdf_res = requests.get(f"{config.API_URL}/api/reports/{s_rec.id}/download?mode={report_mode}", headers=headers)
                        if pdf_res.status_code == 200:
                            st.download_button(
                                label=f"Download {report_mode.capitalize()} PDF Report",
                                data=pdf_res.content,
                                file_name=f"cybershield_report_{s_rec.id}_{report_mode}.pdf",
                                mime="application/pdf"
                            )
                        else:
                            st.error("Failed to generate PDF on server.")
                    except Exception as err:
                        st.error(f"Failed to fetch PDF report: {err}")
                else:
                    # In-process generator and return bytes
                    try:
                        filename = f"cybershield_report_{s_rec.id}_{report_mode}.pdf"
                        pdf_path = config.REPORTS_DIR / filename
                        
                        device_dict = {
                            "serial": d_rec.serial,
                            "model": d_rec.model,
                            "manufacturer": d_rec.manufacturer,
                            "os_version": d_rec.os_version
                        }
                        
                        # Generate PDF
                        ReportGenerator.generate_pdf(s_rec, a_recs, device_dict, str(pdf_path), mode=report_mode)
                        
                        with open(pdf_path, "rb") as f:
                            pdf_bytes = f.read()
                            
                        st.download_button(
                            label=f"Download {report_mode.capitalize()} PDF Report",
                            data=pdf_bytes,
                            file_name=filename,
                            mime="application/pdf"
                        )
                    except Exception as err:
                        st.error(f"Failed to export PDF: {err}")

            st.write("---")

            # Detailed Flagged Apps listing
            st.subheader("🚨 Flagged Threat Items")
            
            flagged = [a for a in a_recs if a.risk_score >= 3.0]
            
            if not flagged:
                st.success("No threats or permissions concerns detected on this device profile.")
            else:
                for app in flagged:
                    # Determine alert box based on risk level
                    alert_color = "orange"
                    if app.risk_level == "CRITICAL":
                        alert_color = "red"
                    elif app.risk_level == "HIGH":
                        alert_color = "red"
                    
                    st.markdown(
                        f"<div style='border-left: 5px solid {alert_color}; padding-left: 15px; margin-bottom: 20px; background-color: rgba(30,50,80,0.2); padding-top: 10px; padding-bottom: 10px;'>"
                        f"<h4 style='margin: 0;'>📱 {app.app_name or app.package_name} (Risk score: {app.risk_score}/10)</h4>"
                        f"<p style='margin: 5px 0 0 0;'><b>Flagged Vectors</b>: {app.flags or 'None'}</p>"
                        f"</div>",
                        unsafe_allow_html=True
                    )
                    
                    with st.expander("🧐 WHY WAS THIS FLAGGED?", expanded=True):
                        st.write(app.explanation)
                        
                        # Show SHAP chart if available
                        if app.shap_values and app.shap_values != "{}":
                            st.plotly_chart(charts.draw_shap_contributions(app.shap_values), use_container_width=True)

                        # Recommendations
                        st.subheader("💡 Recommended Actions")
                        st.write(app.recommendations)

# ----------------- PAGE 2: HISTORY & DRIFT -----------------
elif page == "📊 Scan History & Drift":
    st.title("📊 Baseline & Drift History")
    st.markdown("Assess how a device's threat landscape evolves over time. Select a device to view previous scans and analyze drift/telemetry anomalies.")

    # 1. Fetch devices list
    devices_list = []
    if mode == "api":
        try:
            res = requests.get(f"{config.API_URL}/api/devices")
            if res.status_code == 200:
                devices_list = res.json()
        except Exception:
            pass
    else:
        db_session = SessionLocal()
        try:
            devices_list = db_session.query(Device).all()
            # Convert to dict representation
            devices_list = [{"serial": d.serial, "nickname": d.nickname, "model": d.model, "manufacturer": d.manufacturer} for d in devices_list]
        except Exception:
            pass
        finally:
            db_session.close()

    if not devices_list:
        st.info("No scanned devices found. Go to 'Threat Scanner' to scan a device profile first.")
    else:
        device_map = {f"{d['nickname']} ({d['serial']})": d for d in devices_list}
        selected_key = st.selectbox("Select Registered Device for Drift Audit", list(device_map.keys()))
        target_device = device_map[selected_key]

        # 2. Get past scans
        scans_history = []
        if mode == "api":
            try:
                tok = st.session_state["auth_token"]
                if not tok:
                    login_res = requests.post(f"{config.API_URL}/api/auth/login", data={"username": "admin", "password": "cybershield2026"})
                    tok = login_res.json()["access_token"]
                res = requests.get(f"{config.API_URL}/api/scans/history/{target_device['serial']}", headers={"Authorization": f"Bearer {tok}"})
                if res.status_code == 200:
                    scans_history = res.json()
            except Exception as e:
                st.error(f"Error loading scans: {e}")
        else:
            db_session = SessionLocal()
            try:
                from api.routes.scans import get_scan_history
                mock_user = User(username="admin", role="advocate")
                scans_history = get_scan_history(target_device["serial"], db_session, mock_user)
                # Convert list to dict list
                scans_history = [{"id": s.id, "timestamp": s.timestamp, "risk_score": s.risk_score, "risk_level": s.risk_level} for s in scans_history]
            except Exception as e:
                st.error(f"Error loading scans: {e}")
            finally:
                db_session.close()

        if not scans_history:
            st.warning("No scans recorded for this device.")
        else:
            # Display timeline drift
            class ObjView(object):
                def __init__(self, d):
                    self.__dict__ = d
            st.plotly_chart(charts.draw_drift_timeline([ObjView(s) for s in scans_history]), use_container_width=True)

            # Compare Scans
            st.subheader("🔬 Drift Comparison Analyzer")
            scan_options = {f"Scan {s['id']} — {s['timestamp']} (Risk: {s['risk_score']}%)": s for s in scans_history}
            selected_scan_key = st.selectbox("Select Target Scan to Compare", list(scan_options.keys()))
            target_scan = scan_options[selected_scan_key]

            # Trigger Diff
            diff_data = None
            if mode == "api":
                try:
                    tok = st.session_state["auth_token"] or login_res.json()["access_token"]
                    res = requests.get(f"{config.API_URL}/api/scans/{target_scan['id']}/diff", headers={"Authorization": f"Bearer {tok}"})
                    if res.status_code == 200:
                        diff_data = res.json()
                except Exception as e:
                    st.error(f"Failed to calculate diff: {e}")
            else:
                db_session = SessionLocal()
                try:
                    from api.routes.scans import get_scan_diff
                    mock_user = User(username="admin", role="advocate")
                    diff_data = get_scan_diff(target_scan["id"], db_session, mock_user)
                except Exception as e:
                    st.error(f"Failed to calculate diff: {e}")
                finally:
                    db_session.close()

            if diff_data:
                if not diff_data.get("has_baseline", False):
                    st.info(diff_data.get("message"))
                else:
                    diff = diff_data["diff"]
                    
                    # Layout diff
                    col1, col2, col3 = st.columns(3)
                    with col1:
                        st.markdown(f"**Newly Installed Apps**: `{len(diff['added_apps'])}`")
                        for app in diff['added_apps']:
                            st.write(f"- ⚠️ **{app['app_name']}** ({app['package_name']})")
                            st.write(f"  *Granted Permissions*: {', '.join([p.split('.')[-1] for p in app['permissions']])}")
                    
                    with col2:
                        st.markdown(f"**Uninstalled Apps**: `{len(diff['removed_apps'])}`")
                        for app in diff['removed_apps']:
                            st.write(f"- {app['app_name']}")
                            
                    with col3:
                        st.markdown(f"**Permission Creep / Modified Apps**: `{len(diff['modified_apps'])}`")
                        for app in diff['modified_apps']:
                            st.write(f"- 🔄 **{app['app_name']}**")
                            if app['added_permissions']:
                                st.write(f"  *Added*: <span style='color: #ff9100;'>{', '.join([p.split('.')[-1] for p in app['added_permissions']])}</span>", unsafe_allow_html=True)
                            if app['removed_permissions']:
                                st.write(f"  *Removed*: <span style='color: #00e676;'>{', '.join([p.split('.')[-1] for p in app['removed_permissions']])}</span>", unsafe_allow_html=True)
                    
                    # Highlight critical risk creep
                    if diff.get("risk_increased", False):
                        st.markdown("""
                        <div style='background-color: rgba(255, 23, 68, 0.15); border: 1px solid #ff1744; padding: 15px; border-radius: 4px; margin-top: 15px;'>
                        <h4 style='color: #ff1744; margin:0;'>⚠️ SUSPICIOUS PERMISSION CREEP DETECTED</h4>
                        <p style='margin: 5px 0 0 0;'>An app has modified its security parameters to request location, SMS, call logs, or audio access. This represents the single strongest signature of background stalkerware activation.</p>
                        </div>
                        """, unsafe_allow_html=True)

# ----------------- PAGE 3: SAFETY NET SUPPORT -----------------
elif page == "🛡️ Safety Net Support":
    st.title("🛡️ Technology Safety Net")
    st.markdown("Your safety is paramount. If you suspect your phone is being monitored, please read this guide and access support resources.")

    col1, col2 = st.columns([1.5, 1])

    with col1:
        st.subheader("💡 Safe Stalkerware Handing Guide")
        st.markdown("""
        When managing a potential stalkerware infection, the standard response of "just delete the app" can be dangerous.
        
        **1. Do not alert the abuser**
        - If stalkerware is uninstalled, the monitoring individual will instantly receive a notification that the device has gone offline or the app has been removed. This can trigger an escalation in physical stalking or violence.
        
        **2. Safe Password Resets**
        - If you must change your passwords, do not use the compromised phone.
        - Go to a library, internet cafe, or use a friend's phone.
        - Change your master accounts: primary email, Google Account, Apple ID, banking portals.
        
        **3. Two-Factor Authentication (2FA)**
        - Enable 2FA on all accounts, but use an **Authenticator App** (e.g. Google Authenticator) rather than SMS verification. Stalkerware can intercept SMS messages.
        
        **4. Get a burner phone**
        - If you are planning to leave an abusive situation, purchase a cheap prepaid phone and keep it hidden. Use it to coordinate plans.
        
        **5. Lock down physical access**
        - Stalkerware is usually installed physically. Create a unique screen lock PIN that is not guessable by anyone in your household.
        """)

    with col2:
        st.subheader("📞 Direct Support Lines")
        st.markdown("""
        **United States**
        - **National Domestic Violence Hotline**: 
          - Call: 1-800-799-SAFE (7233)
          - Text: 'START' to 88788
          - Web: [thehotline.org](https://thehotline.org)
        - **National Sexual Assault Hotline (RAINN)**: 
          - Call: 1-800-656-4673
          - Web: [rainn.org](https://rainn.org)
          
        **United Kingdom**
        - **National Domestic Abuse Helpline**:
          - Call: 0808 2000 247
          - Web: [nationaldahelpline.org.uk](https://www.nationaldahelpline.org.uk)
          
        **Canada**
        - **Shelters Safe Map**:
          - Web: [sheltersafe.ca](https://www.sheltersafe.ca)
          
        **International**
        - **Find A Helpline**:
          - Web: [findahelpline.com](https://findahelpline.com)
          - *Instantly indexes local verified helplines in over 100 countries.*
        """)
        
        st.subheader("📚 Anti-Stalkerware Guides")
        st.markdown(
            "- [Coalition Against Stalkerware](https://stopstalkerware.org)\n"
            "- [NNEDV Safety Net Project](https://techsafety.org)\n"
            "- [Spyware Removal Guides by Certo](https://certosoftware.com/guides)"
        )

# ----------------- PAGE 4: AUDIT LOGS (ADVANCE USER) -----------------
elif page == "📋 Forensic Audit Logs":
    st.title("📋 Forensic Audit Trail")
    st.markdown("Caseworker and Advocate forensic ledger. Tracks all system actions to guarantee transparency and verify that scanned details are kept local.")

    # Fetch audit logs
    audit_data = []
    if mode == "api":
        try:
            tok = st.session_state["auth_token"]
            headers = {"Authorization": f"Bearer {tok}"}
            res = requests.get(f"{config.API_URL}/api/audit-logs", headers=headers)
            if res.status_code == 200:
                audit_data = res.json()
            else:
                st.error("Access Denied.")
        except Exception as e:
            st.error(f"Failed to fetch logs: {e}")
    else:
        db_session = SessionLocal()
        try:
            from api.main import get_audit_logs
            mock_user = User(username="admin", role="advocate")
            logs = db_session.query(AuditLog).order_by(AuditLog.timestamp.desc()).all()
            audit_data = [{"id": l.id, "timestamp": l.timestamp, "action": l.action, "details": l.details} for l in logs]
        except Exception as e:
            st.error(f"Failed to fetch logs: {e}")
        finally:
            db_session.close()

    if audit_data:
        df_logs = pd.DataFrame(audit_data)
        st.dataframe(df_logs, use_container_width=True)
    else:
        st.info("No audit logs recorded.")
