import statistics
from collections import defaultdict


class FraudDetector:
    """
    Detects anomalous API behavior per IP using Z-score analysis.

    Flags IPs whose total request volume is statistically abnormal
    compared to all other active IPs. Also flags IPs with a high
    rate of failed (401) requests, which may indicate brute forcing.
    """

    ZSCORE_THRESHOLD = 2.5
    FAIL_RATE_THRESHOLD = 0.6
    MIN_REQUESTS = 5  # minimum requests before we start flagging

    def __init__(self):
        self.total_counts = defaultdict(int)   # ip -> total requests
        self.failed_counts = defaultdict(int)  # ip -> failed requests

    def ingest(self, request: dict) -> dict | None:
        """
        Process a single request.
        Returns an alert dict if anomaly detected, otherwise None.
        """
        ip = request["ip"]
        failed = request["status"] == 401

        self.total_counts[ip] += 1
        if failed:
            self.failed_counts[ip] += 1

        return self._check(ip, request)

    def _check(self, ip: str, request: dict) -> dict | None:
        """Run anomaly checks and return alert if triggered."""
        total = self.total_counts[ip]

        # not enough data yet
        if total < self.MIN_REQUESTS:
            return None

        reasons = []

        # Check 1: High failure rate (brute force signal)
        fail_rate = self.failed_counts[ip] / total
        if fail_rate > self.FAIL_RATE_THRESHOLD:
            reasons.append(f"High failure rate: {fail_rate:.0%}")

        # Check 2: Z-score volume anomaly
        all_counts = list(self.total_counts.values())
        if len(all_counts) >= 3:
            mean = statistics.mean(all_counts)
            stdev = statistics.stdev(all_counts)
            if stdev > 0:
                zscore = (total - mean) / stdev
                if zscore > self.ZSCORE_THRESHOLD:
                    reasons.append(f"Abnormal request volume (Z-score: {zscore:.2f})")

        if not reasons:
            return None

        return {
            "ip": ip,
            "endpoint": request["endpoint"],
            "timestamp": request["timestamp"],
            "total_requests": total,
            "fail_rate": f"{self.failed_counts[ip] / total:.0%}",
            "reasons": reasons,
        }
