# Intelligent Cyber Defense Platform (ICDP)

ICDP is a prototype of an intelligent cybersecurity platform designed to detect and respond to threats in real-time. It combines rule-based detection (for known attack patterns) with statistical anomaly detection.

## Features
- **Log Ingestion**: Reads system and network logs in JSON format.
- **Threat Detection Engine**:
    - **Rule-based**: Detects Brute Force, SQL Injection, XSS, and Path Traversal.
    - **Anomaly-driven**: Uses statistical Z-score analysis to identify unusual traffic spikes from specific IPs.
- **Automated Response**: Executes actions based on threat severity (Blocking IP, Alerting Admin, etc.) and logs events to `data/security_events.log`.
- **Configurable**: Easily adjust thresholds and settings via `src/utils/config.py` or environment variables.

## Project Structure
```
.
├── data/               # Log data and security event logs
├── src/                # Source code
│   ├── data_ingestion/ # Log ingestion modules
│   ├── threat_detection/# Detection logic (rules + anomalies)
│   ├── response_engine/ # Response and logging logic
│   ├── utils/          # Configuration and helpers
│   └── main.py         # Entry point
├── tests/              # Unit tests
└── README.md
```

## Getting Started

### 1. Installation
No external dependencies are required (uses standard Python 3 libraries).

### 2. Generate Sample Data
Run the log generator to create a `logs.json` file with both normal and malicious activity:
```bash
python3 data/log_generator.py
```

### 3. Run the Platform
Execute the main script to process logs, trigger responses, and generate a dashboard:
```bash
export PYTHONPATH=$PYTHONPATH:$(pwd)/src
python3 src/main.py
```

### 4. View the Dashboard
Start the local server to view the visual security dashboard:
```bash
python3 src/dashboard_server.py
```
Then open [http://localhost:8000](http://localhost:8000) in your browser.

### 5. Running Tests
Verify the detection logic with unit tests:
```bash
python3 -m unittest discover tests
```

## Configuration
You can customize behavior in `src/utils/config.py` or by setting environment variables:
- `ICDP_BF_THRESHOLD`: Number of failed logins before triggering Brute Force alert (default: 5).
- `ICDP_ANOMALY_SENSITIVITY`: Z-score sensitivity for anomaly detection (default: 2.0).
