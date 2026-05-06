import threading
import time
import requests
from scapy.all import sniff, wrpcap
import os
import socket
import urllib3
from urllib.parse import urlparse

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def capture_traffic(url, duration=10, output_file="capture.pcap"):
    """
    Captures network traffic while visiting a URL.
    """
    # Parse URL to get hostname and resolve to IP
    parsed_url = urlparse(url)
    hostname = parsed_url.netloc
    try:
        target_ip = socket.gethostbyname(hostname)
    except Exception as e:
        print(f"Error resolving IP for {hostname}: {e}")
        target_ip = None

    packets = []
    stop_sniffing = threading.Event()

    def sniffer_task():
        # Broad capture to ensure we don't miss packets due to IP resolution issues or CDNs
        print(f"Starting broad sniff on default interface for {duration}s...")
        try:
            sniffed = sniff(timeout=duration, store=True)
            packets.extend(sniffed)
        except Exception as e:
            print(f"Sniffing error: {e}")
        stop_sniffing.set()

    # Start sniffer in a separate thread
    capture_start_time = time.time()
    sniff_thread = threading.Thread(target=sniffer_task)
    sniff_thread.start()

    # Wait for sniffer to start
    time.sleep(1)

    # Generate traffic by visiting the URL with more realistic headers
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Connection': 'keep-alive',
        'Upgrade-Insecure-Requests': '1'
    }
    
    try:
        print(f"Visiting {url}...")
        response = requests.get(url, timeout=duration, headers=headers, verify=False)
        print(f"Status Code: {response.status_code}")
    except Exception as e:
        print(f"Request attempt failed for {url}: {e}")

    # Wait for sniffer to finish duration
    sniff_thread.join()

    # Save to pcap
    if packets:
        wrpcap(output_file, packets)
        print(f"Captured {len(packets)} packets. Saved to {output_file}")
        return output_file, target_ip, capture_start_time
    else:
        print("No packets captured.")
        return None, target_ip, capture_start_time
