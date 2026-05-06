from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR
import os
import statistics

def extract_features(pcap_file, target_ip=None, capture_start_time=None, window_duration=10):
    """
    Extracts networking features from a pcap file.
    Filters by target_ip if provided to reduce background noise.
    """
    if not os.path.exists(pcap_file):
        return None

    try:
        packets = rdpcap(pcap_file)
    except Exception as e:
        print(f"Error reading pcap: {e}")
        return None

    if not packets:
        return None

    features = {
        "total_packets": 0,
        "total_bytes": 0,
        "protocols": {"TCP": 0, "UDP": 0, "DNS": 0, "ICMP": 0, "ARP": 0, "HTTPS": 0, "Other": 0},
        "packet_sizes": [],
        "unique_ips": set(),
        "unique_ports": set(),
        "dns_queries": set(),
        "timestamps": [],
        "inter_arrival_times": []
    }

    filtered_packets = []
    for pkt in packets:
        if target_ip and IP in pkt:
            if pkt[IP].src != target_ip and pkt[IP].dst != target_ip:
                continue
        filtered_packets.append(pkt)

    if not filtered_packets:
        filtered_packets = packets

    # Use capture_start_time if provided for absolute timeline sync
    start_ts = capture_start_time if capture_start_time else float(filtered_packets[0].time)
    last_ts = float(filtered_packets[0].time)

    for i, pkt in enumerate(filtered_packets):
        features["total_packets"] += 1
        size = len(pkt)
        features["total_bytes"] += size
        features["packet_sizes"].append(size)
        
        if TCP in pkt:
            features["unique_ports"].add(pkt[TCP].dport)
        elif UDP in pkt:
            features["unique_ports"].add(pkt[UDP].dport)

        # Sync timestamp to capture start
        features["timestamps"].append(max(0, float(pkt.time - start_ts)))
        if i > 0:
            features["inter_arrival_times"].append(float(pkt.time - last_ts))
        last_ts = float(pkt.time)

        if pkt.haslayer(IP):
            features["unique_ips"].add(pkt[IP].dst)

        # FR-3 Protocol breakdown
        if pkt.haslayer('ARP'):
            features["protocols"]["ARP"] += 1
        elif pkt.haslayer(DNS):
            features["protocols"]["DNS"] += 1
            if pkt.haslayer(DNSQR):
                features["dns_queries"].add(pkt[DNSQR].qname.decode('utf-8', errors='ignore'))
        elif TCP in pkt and (pkt[TCP].sport == 443 or pkt[TCP].dport == 443):
            features["protocols"]["HTTPS"] += 1
        elif pkt.haslayer(TCP):
            features["protocols"]["TCP"] += 1
        elif pkt.haslayer(UDP):
            features["protocols"]["UDP"] += 1
        elif pkt.haslayer('ICMP'):
            features["protocols"]["ICMP"] += 1
        else:
            features["protocols"]["Other"] += 1

    # Convert counts to percentages
    total = features["total_packets"]
    if total > 0:
        for proto in features["protocols"]:
            features["protocols"][proto] = round((features["protocols"][proto] / total) * 100, 2)

    # Convert sets to lists for JSON serialization
    features["unique_ips"] = list(features["unique_ips"])
    features["unique_ports"] = list(features["unique_ports"])
    features["dns_queries"] = list(features["dns_queries"])

    # Calculate stats
    if features["packet_sizes"]:
        features["mean_packet_size"] = round(statistics.mean(features["packet_sizes"]), 2)
        features["min_packet_size"] = min(features["packet_sizes"])
        features["max_packet_size"] = max(features["packet_sizes"])
    else:
        features["mean_packet_size"] = 0
        features["min_packet_size"] = 0
        features["max_packet_size"] = 0

    # Calculate Traffic Timeline (Bytes per second)
    # Pad to window_duration to ensure comparison charts line up
    timeline = [0] * (window_duration + 1)
    for i, ts in enumerate(features["timestamps"]):
        sec = int(ts)
        if sec <= window_duration:
            timeline[sec] += features["packet_sizes"][i]
    features["traffic_timeline"] = timeline

    # Packet size histogram buckets
    buckets = {"0-100": 0, "101-500": 0, "501-1000": 0, "1001-1500": 0, "1500+": 0}
    for s in features["packet_sizes"]:
        if s <= 100: buckets["0-100"] += 1
        elif s <= 500: buckets["101-500"] += 1
        elif s <= 1000: buckets["501-1000"] += 1
        elif s <= 1500: buckets["1001-1500"] += 1
        else: buckets["1500+"] += 1
    features["size_histogram"] = buckets

    return features
