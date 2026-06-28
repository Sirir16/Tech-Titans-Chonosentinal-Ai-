import pandas as pd
from scapy.all import rdpcap, IP, TCP, UDP


def analyze_pcap(filename):

    packets = rdpcap(filename)

    packet_data = []

    for packet in packets:

        if IP in packet:

            src_port = None
            dst_port = None

            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport

            elif UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport

            packet_data.append({
                "Source_IP": packet[IP].src,
                "Destination_IP": packet[IP].dst,
                "Protocol": packet[IP].proto,
                "Source_Port": src_port,
                "Destination_Port": dst_port,
                "Packet_Size": len(packet)
            })

    df = pd.DataFrame(packet_data)

    if df.empty:
        return df

    protocol_map = {
        1: "ICMP",
        6: "TCP",
        17: "UDP"
    }

    df["Protocol_Name"] = (
        df["Protocol"]
        .map(protocol_map)
        .fillna("Other")
    )

    return df


def generate_pcap_report(packet_df):

    if packet_df.empty:
        return {
            "Total Packets": 0,
            "Top Source IP": "N/A",
            "Top Destination IP": "N/A",
            "Most Targeted Port": "N/A",
            "Dominant Protocol": "N/A",
            "Risk Score": 0,
            "Threat Level": "LOW"
        }

    top_source = packet_df["Source_IP"].value_counts().idxmax()

    top_destination = packet_df["Destination_IP"].value_counts().idxmax()

    port_counts = packet_df["Destination_Port"].dropna()

    if len(port_counts) > 0:
        top_port = int(port_counts.value_counts().idxmax())
    else:
        top_port = "N/A"

    protocol = packet_df["Protocol_Name"].value_counts().idxmax()

    risk_score = 0

    if top_port == 80:
        risk_score += 40

    if protocol == "TCP":
        risk_score += 30

    if len(packet_df) > 100000:
        risk_score += 20

    if packet_df["Source_IP"].value_counts().max() > 50000:
        risk_score += 10

    risk_score = min(risk_score, 100)

    if risk_score < 30:
        threat = "LOW"

    elif risk_score < 60:
        threat = "MEDIUM"

    elif risk_score < 80:
        threat = "HIGH"

    else:
        threat = "CRITICAL"

    report = {
        "Total Packets": len(packet_df),
        "Top Source IP": top_source,
        "Top Destination IP": top_destination,
        "Most Targeted Port": top_port,
        "Dominant Protocol": protocol,
        "Risk Score": risk_score,
        "Threat Level": threat
    }

    return report