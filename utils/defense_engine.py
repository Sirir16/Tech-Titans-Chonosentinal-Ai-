def generate_defense_response(report, prediction):

    attack = report.get("Dominant Attack", "Unknown")

    defense = []

    if attack == "Brute_Force":

        defense = [
            "Block attacker IP",
            "Enable Multi-Factor Authentication (MFA)",
            "Lock account after multiple failed login attempts",
            "Reset compromised passwords",
            "Notify system administrator"
        ]

    elif attack == "Port_Scan":

        defense = [
            "Block source IP",
            "Close unused ports",
            "Restrict SSH access",
            "Enable Intrusion Detection System (IDS)",
            "Enable Geo-IP filtering"
        ]

    elif attack == "HTTP_DDoS":

        defense = [
            "Enable Rate Limiting",
            "Activate Web Application Firewall (WAF)",
            "Redirect traffic through CDN",
            "Drop suspicious packets",
            "Enable Auto Scaling"
        ]

    elif attack == "ICMP_Flood":

        defense = [
            "Block ICMP traffic",
            "Enable Firewall rules",
            "Limit ICMP requests",
            "Monitor bandwidth",
            "Notify Network Administrator"
        ]

    elif attack == "Web_Crwling":

        defense = [
            "Enable CAPTCHA",
            "Limit request rate",
            "Block suspicious bots",
            "Monitor web logs",
            "Enable Bot Protection"
        ]

    elif attack == "Normal":

        defense = [
            "Continue Monitoring",
            "Keep Firewall Enabled",
            "Maintain Regular Security Updates"
        ]

    else:

        defense = [
            "Monitor traffic",
            "Review logs",
            "Keep firewall updated"
        ]

    return {
        "Prediction": prediction["Next Attack"],
        "Confidence": prediction["Confidence"],
        "Recommended Defense": defense
    }


def calculate_defense_score(report):

    risk = report.get("Risk Score", 0)

    return max(0, 100 - risk)


def estimated_remaining_risk(report):

    risk = report.get("Risk Score", 0)

    return int(risk * 0.35)