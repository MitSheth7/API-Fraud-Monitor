import json
import os
from datetime import datetime

LOG_FILE = "fraud_alerts.log"


class AlertLogger:
    """
    Handles two things:
    - Persists alerts to a JSON log file
    - Renders a live terminal dashboard on every alert
    """

    def __init__(self):
        self.alert_count = 0
        self.total_requests = 0
        self.recent_alerts = []

        # create fresh log file on startup
        with open(LOG_FILE, "w") as f:
            f.write(f"=== Fraud Detection Log - {datetime.now().isoformat()} ===\n")

    def record(self, request: dict, alert: dict | None):
        """Call on every request. Pass alert=None if no anomaly detected."""
        self.total_requests += 1

        if alert is None:
            return

        # persist to log file
        self.alert_count += 1
        entry = {"alert_id": self.alert_count, **alert}
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")

        # update recent alerts list (keep last 8)
        self.recent_alerts.append(alert)
        if len(self.recent_alerts) > 8:
            self.recent_alerts.pop(0)

        # re-render dashboard
        self._render()

    def _render(self):
        """Clear terminal and print live dashboard."""
        os.system("clear" if os.name == "posix" else "cls")

        print("=" * 55)
        print("      API FRAUD DETECTION - LIVE MONITOR")
        print("=" * 55)
        print(f"  Requests Processed : {self.total_requests}")
        print(f"  Alerts Fired       : {self.alert_count}")
        print(f"  Log File           : {os.path.abspath(LOG_FILE)}")
        print(f"  Time               : {datetime.now().strftime('%H:%M:%S')}")
        print("=" * 55)
        print("  RECENT ALERTS")
        print("-" * 55)

        if not self.recent_alerts:
            print("  No alerts yet.\n")
        else:
            for alert in reversed(self.recent_alerts):
                print(f"\n  🚨 {alert['ip']}  →  {alert['endpoint']}")
                print(f"     Requests : {alert['total_requests']}  |  Fail Rate : {alert['fail_rate']}")
                for reason in alert["reasons"]:
                    print(f"     ⚠  {reason}")

        print("\n" + "=" * 55)
        print("  Press Ctrl+C to stop")
