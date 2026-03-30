 
import streamlit as st
import requests
import time

st.set_page_config(page_title="AI WiFi Security Analyzer", layout="wide")

st.title("🧠 AI Wi-Fi Security Analyzer")

with st.sidebar:
    st.header("🔍 Manual Analysis")
    st.info("Input arbitrary Wi-Fi data to predict password patterns.")
    manual_ssid = st.text_input("Enter SSID", placeholder="e.g. TP-Link_ABCD")
    manual_mac = st.text_input("BSSID (MAC Address)", placeholder="e.g. 48:AD:08:XX:XX:XX", help="First 3 bytes (e.g. 48:AD:08) identify the router brand.")
    manual_ip = st.text_input("Gateway IP (Optional)", placeholder="e.g. 192.168.29.1", help="Used to infer the ISP (e.g. 192.168.29.1 is common for Jio).")
    manual_auth = st.selectbox("Security Type", ["WPA2", "WPA3", "Open", "WEP"])
    
    if st.button("Analyze Pattern"):
        if manual_ssid:
            try:
                res = requests.post("http://127.0.0.1:8000/analyze_manual", 
                                    json={"ssid": manual_ssid, "auth": manual_auth, "gateway_ip": manual_ip, "bssid": manual_mac}).json()
                
                st.subheader("Results")
                st.write(f"**Predicted Pattern**: :blue[{res['prediction']}]")
                st.write(f"**Security Assessment**: {res['risk_level']}")
                st.caption(res['reason'])
                
                with st.expander("AI Thinking Log"):
                    for step in res['ai_steps']:
                        st.text(f"→ {step['text']}")
            except Exception as e:
                st.error("Connection to Analysis Engine failed.")
        else:
            st.warning("SSID is required.")


placeholder = st.empty()


while True:

    try:
        data = requests.get("http://127.0.0.1:8000/scan").json()

        with placeholder.container():

            st.subheader("Nearby Networks")

            for net in data:

                color = "green"

                if net["risk_level"] == "High":
                    color = "red"
                elif net["risk_level"] == "Medium":
                    color = "orange"

                st.markdown(
                    f"""
                    **SSID:** {net['ssid']}  
                    Signal: {net['signal']}  
                    Security: {net['auth']}  
                    Risk Score: :{color}[{net['risk_score']}]  
                    Reason: {net['reason']}  
                    **AI Prediction:** :blue[{net.get('prediction', 'Analyzing...')}]
                    """
                )

                with st.expander("Show AI Thinking Process"):
                    steps = net.get("ai_steps", [])
                    for step in steps:
                        st.write(f"🔹 {step['text']}")

                st.divider()

    except:
        st.warning("Backend not running")

    time.sleep(5)