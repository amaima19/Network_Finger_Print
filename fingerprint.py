import datetime
from classify import classify_behavior

def generate_fingerprint(url, features):
    """
    Assembles a structured JSON fingerprint object.
    """
    if not features:
        return None

    # Find top protocol from percentages
    proto_dist = features["protocols"]
    top_proto = max(proto_dist, key=proto_dist.get) if proto_dist else "None"

    label, confidence = classify_behavior(features)

    fingerprint = {
        "site_url": url,
        "capture_timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_packets": features["total_packets"],
        "total_bytes": features["total_bytes"],
        "top_protocol": top_proto,
        "unique_ips": features["unique_ips"],
        "dns_queries": features["dns_queries"],
        "mean_packet_size": features["mean_packet_size"],
        "max_packet_size": features["max_packet_size"],
        "protocol_distribution": proto_dist,
        "behavior_label": label,
        "confidence": confidence,
        "size_histogram": features["size_histogram"],
        "traffic_timeline": features["traffic_timeline"]
    }

    return fingerprint
