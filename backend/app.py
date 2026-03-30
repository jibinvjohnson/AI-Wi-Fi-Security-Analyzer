import asyncio
import subprocess
import re
import json
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from typing import List, Dict, Any

app = FastAPI(title="AI Wi-Fi Analyzer")

# Allow CORS for React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)

    async def broadcast(self, message: str):
        for connection in self.active_connections:
            try:
                await connection.send_text(message)
            except Exception as e:
                print(f"Error broadcasting to client: {e}")

manager = ConnectionManager()


def get_risk_score(auth: str, enc: str) -> Dict[str, Any]:
    """Calculate security risk based on Authentication and Encryption."""
    auth = auth.upper()
    
    if "OPEN" in auth or auth == "" or auth == "NONE":
        return {
            "score": 10,
            "risk_level": "High",
            "color": "red",
            "reasoning": "Open network detected -> High vulnerability to packet sniffing."
        }
    elif "WEP" in auth:
        return {
            "score": 25,
            "risk_level": "High",
            "color": "red",
            "reasoning": "WEP encryption detected -> Highly insecure, easily cracked."
        }
    elif "WPA3" in auth:
        return {
            "score": 95,
            "risk_level": "Low",
            "color": "green",
            "reasoning": "WPA3 detected -> Strong forward secrecy and encryption."
        }
    elif "WPA2" in auth:
        return {
            "score": 75,
            "risk_level": "Moderate",
            "color": "yellow",
            "reasoning": "WPA2 detected -> Moderate security. Adequate for most uses."
        }
    elif "WPA" in auth:
        return {
            "score": 50,
            "risk_level": "Medium",
            "color": "yellow",
            "reasoning": "WPA detected -> Older standard. Recommend upgrading to WPA2/WPA3."
        }
    else:
        return {
            "score": 50,
            "risk_level": "Unknown",
            "color": "gray",
            "reasoning": f"Unknown encryption ({auth}) -> Proceed with caution."
        }


# Advanced Forensic Database of Common/Default Wi-Fi Password Patterns
ISP_PASSWORD_DB = {
    "KERALAVISION": ["Root@Kvblcpe", "admin", "admin@123", "password", "stdONU101", "12345678"],
    "BSNL": ["admin", "password", "stdONU101", "bsnl@123", "bsnl12345"],
    "JIO": ["Jiocentrum", "JioNet@123", "admin123", "Jio@123"],
    "AIRTEL": ["admin", "password", "air123456", "Airtel@123", "airtel@123"],
    "TP-LINK": ["admin", "password", "adminL1nk", "tplink_password"],
    "D-LINK": ["admin", "password", "12345678", "dlink@123"],
    "ALLIANCE": ["admin", "password", "Alliance@123"],
    "ACT": ["act123", "admin", "password"],
    "NETIS": ["password", "guest", "admin"],
    "DIGISOL": ["admin", "password", "12345678"],
    "SYROTECH": ["admin", "stdONU101", "password"]
}

# MAC Organizationally Unique Identifier (OUI) Database
MAC_OUI_DB = {
    "48:AD:08": "HUAWEI (Common for KV/Jio)",
    "8C:21:0A": "TP-LINK",
    "A0:F3:C1": "TP-LINK",
    "EC:17:2F": "TP-LINK",
    "1C:7E:E5": "D-LINK",
    "00:0D:88": "D-LINK",
    "74:A7:8E": "ZTE",
    "2C:30:33": "NETGEAR",
    "00:14:6C": "NETGEAR",
    "0C:37:DC": "HUAWEI",
    "00:9A:CD": "HUAWEI",
}

def infer_vendor_from_mac(bssid: str) -> str:
    """Identify manufacturer prefix from MAC address."""
    if not bssid or bssid == "Unknown":
        return ""
    
    # Standardize BSSID format to XX:XX:XX
    clean_mac = bssid.replace("-", ":").upper()
    prefix = ":".join(clean_mac.split(":")[:3])
    
    return MAC_OUI_DB.get(prefix, "")


def predict_password_pattern(ssid: str, bssid: str = "") -> str:
    """Predicts common default password patterns for known vendors and ISPs."""
    ssid_upper = ssid.upper()
    vendor = infer_vendor_from_mac(bssid)
    candidates = []
    
    # Priority 1: Match by SSID (Specific ISP patterns)
    for key, patterns in ISP_PASSWORD_DB.items():
        if key in ssid_upper:
            candidates.extend(patterns)
    
    # Priority 2: Match by Vendor (Hardware patterns)
    if not candidates and vendor:
        if "TP-LINK" in vendor:
            candidates.extend(ISP_PASSWORD_DB["TP-LINK"])
        elif "D-LINK" in vendor:
            candidates.extend(ISP_PASSWORD_DB["D-LINK"])
        elif "HUAWEI" in vendor or "ZTE" in vendor:
            candidates.extend(ISP_PASSWORD_DB["KERALAVISION"]) # KV common ONT vendors
            
    if candidates:
        return " | ".join(candidates[:3]) + " (Likely Defaults)"
    else:
        return "Custom / High Complexity (No Default Pattern Found)"


def scan_networks() -> List[Dict[str, Any]]:
    """Runs OS command to get local Wi-Fi networks and parses them."""
    try:
        # Check output for Windows
        output = subprocess.check_output(["netsh", "wlan", "show", "networks", "mode=bssid"], text=True)
    except Exception as e:
        print(f"Error scanning networks: {e}")
        return []

    networks = []
    current_net = None

    for line in output.split('\n'):
        line = line.strip()
        if not line:
            continue

        if line.startswith("SSID "):
            if current_net and 'bssid' in current_net:
                networks.append(current_net)
            
            # Extract SSID name
            parts = line.split(":", 1)
            ssid_name = parts[1].strip() if len(parts) > 1 else "Unknown"
            if not ssid_name:
                ssid_name = "Hidden Network"
                
            current_net = {
                "id": str(len(networks) + 1),
                "ssid": ssid_name,
                "auth": "Unknown",
                "encryption": "Unknown",
                "bssid": "Unknown",
                "signal": 0,
                "channel": 0
            }

        elif current_net is not None:
            if line.startswith("Authentication"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    current_net["auth"] = parts[1].strip()
            elif line.startswith("Encryption"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    current_net["encryption"] = parts[1].strip()
            elif line.startswith("BSSID"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    current_net["bssid"] = parts[1].strip()
            elif line.startswith("Signal"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    sig_str = parts[1].strip()
                    try:
                        current_net["signal"] = int(sig_str.replace('%', ''))
                    except:
                        current_net["signal"] = 0
            elif line.startswith("Channel"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    try:
                        current_net["channel"] = int(parts[1].strip())
                    except:
                        current_net["channel"] = 0

    if current_net and 'bssid' in current_net:
        networks.append(current_net)

    # Process Risk Score for all detected networks
    for net in networks:
        risk_data = get_risk_score(net["auth"], net["encryption"])
        net["risk_score"] = risk_data["score"]
        net["risk_level"] = risk_data["risk_level"]
        net["color_code"] = risk_data["color"]
        net["reason"] = risk_data["reasoning"]
        
        # New Prediction logic
        prediction = predict_password_pattern(net["ssid"])
        net["prediction"] = prediction
        
        # Build step-by-step AI thinking steps
        net["ai_steps"] = [
            {"step": 1, "text": f"Scanning environment -> Detected SSID: {net['ssid']}"},
            {"step": 2, "text": f"Measuring signal strength -> RSSI at {net['signal']}% on Channel {net['channel']}"},
            {"step": 3, "text": f"Identifying encryption -> Handshake type: {net['auth']} with {net['encryption']} cipher"},
            {"step": 4, "text": f"Evaluating security posture -> {risk_data['reasoning']}"},
            {"step": 5, "text": f"AI Pattern Recognition -> Predicted Password Pattern: {prediction}"},
            {"step": 6, "text": f"Assigning final risk score -> Score {risk_data['score']}/100"}
        ]

    # Sort by signal strength
    networks.sort(key=lambda x: x["signal"], reverse=True)
    return networks


async def scanner_task():
    """Background task to continuously scan and push updates to clients."""
    while True:
        if manager.active_connections:
            networks = scan_networks()
            data = {
                "type": "scan_update",
                "networks": networks,
                "timestamp": asyncio.get_event_loop().time()
            }
            await manager.broadcast(json.dumps(data))
        else:
            # Slow down scanning if no clients are connected
            pass
        
        await asyncio.sleep(4) # Scan every 4 seconds


@app.on_event("startup")
async def startup_event():
    # Start the background scanner task
    asyncio.create_task(scanner_task())


@app.get("/")
def read_root():
    return {"status": "AI Wi-Fi Analyzer Backend is Running", "ws_endpoint": "ws://localhost:8000/ws"}


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        # Trigger an immediate scan and send on connect
        networks = scan_networks()
        data = {
            "type": "scan_update",
            "networks": networks,
            "timestamp": asyncio.get_event_loop().time()
        }
        await websocket.send_text(json.dumps(data))
        
        while True:
            # Wait for any messages from client (if needed)
            _ = await websocket.receive_text()
            
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        manager.disconnect(websocket)
        print(f"WebSocket error: {e}")


@app.get("/scan")
def get_scan():
    """Endpoint for simple dashboard to poll data."""
    networks = scan_networks()
    return networks


from pydantic import BaseModel

class ManualScanReq(BaseModel):
    ssid: str
    auth: str = "WPA2"
    gateway_ip: str = ""
    bssid: str = ""


@app.post("/analyze_manual")
def analyze_manual(req: ManualScanReq):
    """Manually analyze details provided by the user."""
    # Infer vendor from IP/MAC if SSID is generic
    inferred_ssid = req.ssid
    vendor_hint = infer_vendor_from_mac(req.bssid)
    
    if req.gateway_ip:
        if "192.168.29.1" in req.gateway_ip:
            inferred_ssid = f"{req.ssid} (JIO Inferred from IP)"
        elif "192.168.18.1" in req.gateway_ip:
            inferred_ssid = f"{req.ssid} (KERALAVISION Inferred from IP)"
    
    risk_data = get_risk_score(req.auth, "Unknown")
    prediction = predict_password_pattern(inferred_ssid, req.bssid)
    
    return {
        "ssid": req.ssid,
        "auth": req.auth,
        "bssid": req.bssid,
        "gateway_ip": req.gateway_ip,
        "risk_score": risk_data["score"],
        "risk_level": risk_data["risk_level"],
        "reason": risk_data["reasoning"],
        "prediction": prediction,
        "vendor": vendor_hint,
        "ai_steps": [
            {"step": 1, "text": f"Analyzing manual data -> SSID: {req.ssid}, BSSID: {req.bssid or 'Not Provided'}"},
            {"step": 2, "text": f"Provider Inference -> {inferred_ssid}" if req.gateway_ip else "Provider Identification -> Based on SSID/MAC"},
            {"step": 3, "text": f"Hardware Analysis -> Detected: {vendor_hint}" if vendor_hint else "Hardware Analysis -> Generic hardware detected"},
            {"step": 4, "text": f"AI Pattern Recognition -> Predicted Password Pattern: {prediction}"},
            {"step": 5, "text": f"Final assessment -> {risk_data['risk_level']} Risk"}
        ]
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
