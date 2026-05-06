from flask import Flask, render_template, request, jsonify
import os
import time
from capture import capture_traffic
from extract import extract_features
from fingerprint import generate_fingerprint

app = Flask(__name__)

# Ensure pcap directory exists
PCAP_DIR = "pcaps"
if not os.path.exists(PCAP_DIR):
    os.makedirs(PCAP_DIR)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/analyze', methods=['POST'])
def analyze():
    data = request.json
    url = data.get('url')
    if not url:
        return jsonify({"error": "URL is required"}), 400

    try:
        # 1. Capture
        timestamp = int(time.time())
        pcap_path = os.path.join(PCAP_DIR, f"capture_{timestamp}.pcap")
        
        # We wrap this to catch timeouts or resolution errors
        pcap_path, target_ip, start_time = capture_traffic(url, duration=10, output_file=pcap_path)
        
        if not pcap_path or not os.path.exists(pcap_path):
            return jsonify({"error": f"Could not capture traffic for {url}. The website might be down or unreachable."}), 500

        # 2. Extract
        features = extract_features(pcap_path, target_ip=target_ip, capture_start_time=start_time)
        if not features or features.get('total_packets', 0) == 0:
            return jsonify({"error": "No packets captured. Ensure you have Npcap installed and an active internet connection."}), 500

        # 3. Fingerprint
        fingerprint = generate_fingerprint(url, features)
        
        return jsonify(fingerprint)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/compare', methods=['POST'])
def compare():
    data = request.json
    url1 = data.get('url1')
    url2 = data.get('url2')
    
    if not url1 or not url2:
        return jsonify({"error": "Two URLs are required"}), 400

    results = []
    timestamp = int(time.time())
    for i, url in enumerate([url1, url2]):
        pcap_path = os.path.join(PCAP_DIR, f"compare_{i}_{timestamp}.pcap")
        pcap_path, target_ip, start_time = capture_traffic(url, duration=10, output_file=pcap_path)
        features = extract_features(pcap_path, target_ip=target_ip, capture_start_time=start_time)
        if features:
            results.append(generate_fingerprint(url, features))
        else:
            results.append({"error": f"Failed to capture {url}", "site_url": url})

    # Create Diff Object
    diff = {}
    if len(results) == 2 and "error" not in results[0] and "error" not in results[1]:
        diff = {
            "more_bytes": url1 if results[0]["total_bytes"] > results[1]["total_bytes"] else url2,
            "more_packets": url1 if results[0]["total_packets"] > results[1]["total_packets"] else url2,
            "larger_packets": url1 if results[0]["mean_packet_size"] > results[1]["mean_packet_size"] else url2,
            "more_hosts": url1 if len(results[0]["unique_ips"]) > len(results[1]["unique_ips"]) else url2,
        }

    return jsonify({
        "fingerprints": results,
        "diff": diff
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000)
