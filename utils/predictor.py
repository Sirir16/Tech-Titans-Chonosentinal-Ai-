def predict_next_attack(report):

    attack = report.get("Dominant Attack", "Unknown")

    prediction = "Unknown"
    confidence = 50

    if attack == "Port_Scan":
        prediction = "SSH Brute Force"
        confidence = 84

    elif attack == "Brute_Force":
        prediction = "Privilege Escalation"
        confidence = 89

    elif attack == "HTTP_DDoS":
        prediction = "Service Outage"
        confidence = 92

    elif attack == "ICMP_Flood":
        prediction = "DDoS Amplification"
        confidence = 86

    elif attack == "Web_Crwling":
        prediction = "Credential Harvesting"
        confidence = 72

    elif attack == "Normal":
        prediction = "No Threat Detected"
        confidence = 100

    return {
        "Next Attack": prediction,
        "Confidence": confidence
    }
    