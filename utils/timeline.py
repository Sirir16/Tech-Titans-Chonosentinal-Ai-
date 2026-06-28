def generate_attack_timeline(report):

    attack = report.get("Dominant Attack", "Unknown")

    prediction = report.get("Next Attack Prediction", "Unknown")

    timeline = []

    if attack == "Port_Scan":

        timeline = [
            "Reconnaissance",
            "Port Scan",
            prediction
        ]

    elif attack == "Brute_Force":

        timeline = [
            "Reconnaissance",
            "Port Scan",
            "Brute Force",
            prediction
        ]

    elif attack == "HTTP_DDoS":

        timeline = [
            "Traffic Spike",
            "HTTP Flood",
            prediction
        ]

    elif attack == "ICMP_Flood":

        timeline = [
            "ICMP Flood",
            prediction
        ]

    elif attack == "Web_Crwling":

        timeline = [
            "Reconnaissance",
            "Web Crawling",
            prediction
        ]

    elif attack == "Normal":

        timeline = [
            "Normal Traffic"
        ]

    else:

        timeline = [
            attack,
            prediction
        ]

    return timeline