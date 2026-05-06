def classify_behavior(features):
    """
    Classifies website behavior based on extracted features.
    Rules:
    - Streaming: High bytes, large packets (>800 mean), mostly TCP.
    - Social Media: Frequent packets, many unique IPs, mix of protocols.
    - Static Content: Low packet count, low DNS queries.
    - API-Heavy: Small packets (<300 mean), many small bursts.
    """
    total_packets = features.get("total_packets", 0)
    total_bytes = features.get("total_bytes", 0)
    mean_size = features.get("mean_packet_size", 0)
    unique_ips = len(features.get("unique_ips", []))
    dns_count = len(features.get("dns_queries", []))

    # FR-5 Traffic Classification Logic
    # 1. Streaming: high byte volume, large average packet size, mostly TCP/HTTPS
    if total_bytes > 500000 and mean_size > 700:
        return "Streaming", 90
    
    # 2. Social Media: frequent small packets, many unique IPs, mix of protocols
    elif unique_ips > 10 and dns_count > 5:
        return "Social Media", 85
    
    # 3. Static Content: low packet count, short session duration, minimal DNS
    elif total_packets < 100 and dns_count < 3:
        return "Static Content", 80
    
    # 4. API-Heavy: very small packets, rapid cycles (many packets but low bytes), HTTPS dominant
    elif mean_size < 300 and total_packets > 150:
        return "API-Heavy", 75
    
    # 5. Unknown: does not match any pattern
    else:
        return "Unknown", 50
