
import streamlit as st

from backend.threat_engine import analyze_url
from backend.ip_scanner import analyze_ip
from backend.malware_analysis import analyze_file
from backend.virustotal import check_file_hash
from backend.database import create_database, save_scan


# Database
create_database()


# Page configuration
st.set_page_config(
    page_title="Cyber Assist | Threat Intelligence",
    page_icon="🛡️",
    layout="wide"
)


# Custom CSS
st.markdown("""
<style>
.stApp {
    background-color: #07111f;
    color: white;
}
[data-testid="stSidebar"] {
    background-color: #101e30;
}
h1, h2, h3 {
    color: #00d4ff !important;
}
div[data-testid="stMetric"] {
    background: #13243a;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #17405a;
}
</style>
""", unsafe_allow_html=True)


# Sidebar
st.sidebar.title("🛡️ CYBER ASSIST")
st.sidebar.caption("AI-Powered Cyber Threat Intelligence")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "URL Scanner",
        "IP Scanner",
        "Malware Analysis",
        "Threat Reports"
    ]
)

st.sidebar.divider()
st.sidebar.success("System Interface Online")
st.sidebar.caption("Version 1.0 | Development Build")


# DASHBOARD
if page == "Dashboard":

    st.title("🛡️ Cyber Threat Intelligence")
    st.write("Monitor, analyze and understand cybersecurity threats.")

    st.divider()

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Threats Detected", "128", "+12")
    col2.metric("Safe Scans", "342", "+25")
    col3.metric("Critical Alerts", "08", "-2")
    col4.metric("Risk Level", "Medium")

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("📈 Weekly Threat Activity")

        days = [
            "Monday", "Tuesday", "Wednesday",
            "Thursday", "Friday", "Saturday", "Sunday"
        ]

        values = [12, 18, 10, 25, 20, 30, 15]

        for day, value in zip(days, values):
            st.write(f"{day} — {value} threats")
            st.progress(value / 30)

    with right:

        st.subheader("🎯 Threat Categories")

        categories = {
            "Phishing": 45,
            "Malware": 30,
            "Suspicious IP": 20,
            "Other": 15
        }

        for category, count in categories.items():
            st.write(f"{category} — {count}%")
            st.progress(count / 100)

    st.divider()

    st.subheader("🚨 Recent Security Events")

    events = [
        ("Suspicious URL", "High", "Detected"),
        ("Malware File", "Critical", "Detected"),
        ("Unknown IP", "Medium", "Under Review"),
        ("Phishing Domain", "High", "Detected")
    ]

    for threat, severity, status in events:

        a, b, c = st.columns(3)

        a.write(threat)
        b.write(severity)
        c.write(status)


# URL SCANNER
elif page == "URL Scanner":

    st.title("🌐 URL Threat Scanner")

    st.write("Analyze website URLs for potential security threats.")

    url = st.text_input(
        "Enter website URL",
        placeholder="https://example.com"
    )

    if st.button("🔍 Analyze URL"):

        if url.strip():

            try:

                result = analyze_url(url.strip())

                if isinstance(result, dict):

                    score = result.get("score", 0)
                    risk = result.get("risk", "Unknown")
                    domain = result.get("domain", "Not available")
                    reasons = result.get("reasons", [])

                    st.success("URL analysis completed!")

                    st.subheader("Analysis Results")

                    st.write("Domain:", domain)

                    st.metric("Risk Score", f"{score}/100")

                    if str(risk).lower() in ["high", "critical"]:
                        st.error(f"Risk Level: {risk}")

                    elif str(risk).lower() == "medium":
                        st.warning(f"Risk Level: {risk}")

                    else:
                        st.success(f"Risk Level: {risk}")

                    st.subheader("Detection Reasons")

                    if reasons:
                        for reason in reasons:
                            st.write("⚠️", reason)
                    else:
                        st.write("No detection reasons returned.")

                    save_scan(
                        scan_type="URL",
                        target=url.strip(),
                        risk=risk,
                        score=score,
                        details=str(reasons)
                    )

                    st.success("Scan saved successfully!")

                else:
                    st.error("Invalid analysis result.")

            except Exception as e:

                st.error(f"URL analysis failed: {e}")

        else:

            st.warning("Please enter a URL.")


# IP SCANNER
elif page == "IP Scanner":

    st.title("🌐 IP Address Scanner")

    st.write("Analyze IP addresses for potential security threats.")

    ip = st.text_input(
        "Enter IP Address",
        placeholder="8.8.8.8"
    )

    if st.button("🔍 Analyze IP"):

        if ip.strip():

            try:

                result = analyze_ip(ip.strip())

                st.success("IP Analysis Completed")

                st.subheader("IP Analysis Results")

                st.write(result)

            except Exception as e:

                st.error(f"IP analysis failed: {e}")

        else:

            st.warning("Please enter an IP address.")


# MALWARE ANALYSIS
elif page == "Malware Analysis":

    st.title("🦠 Malware Analysis")

    st.write("Upload a file to inspect its basic properties.")

    uploaded_file = st.file_uploader(
        "Upload a file",
        key="malware_file"
    )

    if uploaded_file:

        try:

            result = analyze_file(uploaded_file)

            st.success("File analysis completed!")

            st.subheader("File Information")

            st.write("Filename:", result["file_name"])
            st.write("File Size:", f"{result['file_size']} bytes")
            st.write("Extension:", result["extension"])
            st.write("File Type:", result["file_type"])

            st.subheader("SHA-256 Hash")

            st.code(result["sha256"])

            st.divider()

            st.subheader("🛡️ VirusTotal Threat Intelligence")

            if st.button("Check VirusTotal Reputation"):

                vt_result = check_file_hash(result["sha256"])

                if vt_result["status"] == "success":

                    st.success("VirusTotal analysis retrieved!")

                    col1, col2, col3, col4 = st.columns(4)

                    col1.metric("Malicious", vt_result["malicious"])
                    col2.metric("Suspicious", vt_result["suspicious"])
                    col3.metric("Harmless", vt_result["harmless"])
                    col4.metric("Undetected", vt_result["undetected"])

                    if vt_result["malicious"] > 0:
                        st.error("Potential malicious detections found!")
                    else:
                        st.success("No malicious detections reported.")

                elif vt_result["status"] == "not_found":

                    st.warning(vt_result["message"])

                else:

                    st.error(vt_result["message"])

        except Exception as e:

            st.error(f"File analysis failed: {e}")


# THREAT REPORTS
elif page == "Threat Reports":

    st.title("📊 Threat Intelligence Reports")

    st.write("Security reports and historical scan results.")

    st.info("Report generation will be implemented later.")


# FOOTER
st.divider()

st.caption(
    "CYBER ASSIST | AI-Powered Cyber Threat Intelligence Platform"
)
