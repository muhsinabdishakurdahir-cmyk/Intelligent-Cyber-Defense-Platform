from data_ingestion.ingestor import LogIngestor
from threat_detection.detector import ThreatDetector
from threat_detection.anomaly_detector import AnomalyDetector
from response_engine.responder import ResponseEngine
from utils.config import config
from utils.reporter import HTMLReporter
import os

def main():
    print("====================================================")
    print("   Intelligent Cyber Defense Platform (ICDP) v1.0   ")
    print("====================================================\n")

    if not os.path.exists(config.LOG_FILE_PATH):
        print(f"[ERROR] Log file {config.LOG_FILE_PATH} not found.")
        print("Please run 'python3 data/log_generator.py' to generate sample data.")
        return

    # 1. Ingestion
    print(f"[1] Ingesting logs from {config.LOG_FILE_PATH}...")
    ingestor = LogIngestor(config.LOG_FILE_PATH)
    logs = ingestor.ingest_logs()
    print(f"    - Total logs ingested: {len(logs)}")

    # 2. Detection
    print("[2] Running threat detection engines...")

    # Rule-based detection
    detector = ThreatDetector(failure_threshold=config.BRUTE_FORCE_THRESHOLD)
    rule_threats = detector.analyze(logs)
    print(f"    - Rule-based threats detected: {len(rule_threats)}")

    # Anomaly detection
    anomaly_detector = AnomalyDetector(sensitivity=config.ANOMALY_SENSITIVITY)
    anomalies = anomaly_detector.analyze(logs)
    print(f"    - Anomalies detected: {len(anomalies)}")

    all_threats = rule_threats + anomalies
    print(f"    - Total potential threats to process: {len(all_threats)}")

    # 3. Response
    print("\n[3] Executing automated response actions...")
    responder = ResponseEngine()
    responder.execute(all_threats)

    # 4. Reporting
    print("\n[4] Generating visual dashboard...")
    reporter = HTMLReporter()
    reporter.generate(logs, all_threats, responder.actions_taken)

    print("\n====================================================")
    print("           Security Analysis Complete")
    print("====================================================")

if __name__ == "__main__":
    main()
