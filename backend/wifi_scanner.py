 
import subprocess
import re

def scan_wifi():
    networks = []

    result = subprocess.check_output(
        ["netsh", "wlan", "show", "networks", "mode=bssid"],
        shell=True
    ).decode()

    ssid = None
    signal = None
    auth = None

    for line in result.split("\n"):

        if "SSID" in line:
            ssid = line.split(":")[1].strip()

        elif "Signal" in line:
            signal = line.split(":")[1].strip()

        elif "Authentication" in line:
            auth = line.split(":")[1].strip()

            networks.append({
                "ssid": ssid,
                "signal": signal,
                "auth": auth
            })

    return networks