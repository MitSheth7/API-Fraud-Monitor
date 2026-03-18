import random
import time
from datetime import datetime

from detector import FraudDetector
from logger import AlertLogger

# --- Simulator config ---
NORMAL_IPS = [f"192.168.1.{i}" for i in range(1, 15)]
SUSPICIOUS_IPS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
ENDPOINTS = ["/login", "/transfer", "/balance", "/logout", "/register"]
REQUEST_RATE = 0.2  # seconds between requests


def generate_request() -> dict:
    """Generate a single fake API request."""
    # 15% chance request comes from a suspicious IP
    if random.random() < 0.15:
        ip = random.choice(SUSPICIOUS_IPS)
        status = 401 if random.random() < 0.75 else 200
        endpoint = random.choice(["/login", "/transfer"])
    else:
        ip = random.choice(NORMAL_IPS)
        status = 401 if random.random() < 0.1 else 200
        endpoint = random.choice(ENDPOINTS)

    return {
        "ip": ip,
        "endpoint": endpoint,
        "status": status,
        "timestamp": datetime.now().isoformat(),
    }


def main():
    detector = FraudDetector()
    logger = AlertLogger()

    print("[*] Starting fraud detection engine...")
    print("[*] Simulating API traffic. Press Ctrl+C to stop.\n")
    time.sleep(1)

    try:
        while True:
            request = generate_request()
            alert = detector.ingest(request)
            logger.record(request, alert)
            time.sleep(REQUEST_RATE)

    except KeyboardInterrupt:
        print(f"\n[Done] Processed {logger.total_requests} requests.")
        print(f"[Done] {logger.alert_count} alerts saved to fraud_alerts.log")


if __name__ == "__main__":
    main()
