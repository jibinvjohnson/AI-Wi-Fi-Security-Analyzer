 
def get_risk_score(auth):

    if "Open" in auth:
        return {
            "score": 95,
            "risk": "High",
            "reason": "Open network detected"
        }

    elif "WEP" in auth:
        return {
            "score": 85,
            "risk": "High",
            "reason": "WEP is outdated"
        }

    elif "WPA2" in auth:
        return {
            "score": 50,
            "risk": "Medium",
            "reason": "WPA2 moderate security"
        }

    elif "WPA3" in auth:
        return {
            "score": 10,
            "risk": "Low",
            "reason": "WPA3 strong encryption"
        }

    return {
        "score": 70,
        "risk": "Unknown",
        "reason": "Unknown security"
    }