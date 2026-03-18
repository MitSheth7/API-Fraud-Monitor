# API Fraud Detection Engine

A real-time fraud detection system that monitors a simulated API request stream, flags suspicious IPs using statistical anomaly detection, and logs alerts to both a live terminal dashboard and a persistent JSON log file.

## How It Works

Every incoming API request is analyzed per IP across two checks:

1. **High Failure Rate** — flags IPs where more than 60% of requests return 401, which may indicate brute force login attempts
2. **Z-Score Volume Analysis** — flags IPs whose total request count is statistically abnormal compared to all other active IPs (Z-score > 2.5)

Alerts are displayed live in the terminal and saved to `fraud_alerts.log` as newline-delimited JSON.

## Project Structure

```
fraud-detection/
├── main.py       # Entry point — simulator and main loop
├── detector.py   # Anomaly detection logic (Z-score + fail rate)
└── logger.py     # JSON alert logging + live terminal dashboard
```

## Run

```bash
python3 main.py
```

Requires Python 3.10+. No external dependencies — uses standard library only.

## Detection Thresholds

| Check | Threshold |
|---|---|
| Failure Rate | > 60% failed requests |
| Volume Anomaly | Z-score > 2.5 across all active IPs |
| Minimum requests before flagging | 5 |

## Sample Output

```
=======================================================
      API FRAUD DETECTION - LIVE MONITOR
=======================================================
  Requests Processed : 98
  Alerts Fired       : 4
  Log File           : /fraud-detection/fraud_alerts.log
  Time               : 14:32:05
=======================================================
  RECENT ALERTS
-------------------------------------------------------

  🚨 10.0.0.1  →  /login
     Requests : 12  |  Fail Rate : 75%
     ⚠  High failure rate: 75%
     ⚠  Abnormal request volume (Z-score: 2.83)
```

## Log Format

Each alert is written as a JSON object on a new line:

```json
{
  "alert_id": 1,
  "ip": "10.0.0.1",
  "endpoint": "/login",
  "timestamp": "2025-01-15T14:32:04",
  "total_requests": 12,
  "fail_rate": "75%",
  "reasons": ["High failure rate: 75%", "Abnormal request volume (Z-score: 2.83)"]
}
```
