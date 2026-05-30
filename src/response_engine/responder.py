import logging
import datetime

# Configure logging to a file
logging.basicConfig(
    filename='data/security_events.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

class ResponseEngine:
    def __init__(self):
        self.actions_taken = []

    def handle_threat(self, threat):
        ip = threat.get('source_ip')
        threat_type = threat.get('type')
        details = threat.get('details')

        action = ""
        severity = "INFO"

        if "Brute Force" in threat_type:
            action = f"BLOCKING IP: {ip} for 24 hours."
            severity = "CRITICAL"
        elif "Injected Attack" in threat_type:
            action = f"IMMEDIATE BLOCK: {ip} due to exploitation attempt."
            severity = "CRITICAL"
        elif "Suspicious Resource" in threat_type:
            action = f"ALERTING ADMIN: Potential scanning from IP: {ip}."
            severity = "WARNING"
        elif "Anomaly" in threat_type:
            action = f"INCREASING MONITORING: Anomaly detected for IP: {ip}."
            severity = "LOW"
        else:
            action = f"LOGGING: Unrecognized threat from IP: {ip}."
            severity = "INFO"

        message = f"[RESPONSE][{severity}] {action} | Details: {details}"
        print(message)

        # Log to file
        if severity == "CRITICAL":
            logging.critical(message)
        elif severity == "WARNING":
            logging.warning(message)
        else:
            logging.info(message)

        self.actions_taken.append({
            "timestamp": datetime.datetime.now().isoformat(),
            "ip": ip,
            "threat_type": threat_type,
            "action": action,
            "severity": severity
        })

    def execute(self, threats):
        if not threats:
            print("[RESPONSE] No threats detected. No action needed.")
            return

        print(f"[RESPONSE] Processing {len(threats)} threats...")
        for threat in threats:
            self.handle_threat(threat)
        print(f"[RESPONSE] Actions recorded in data/security_events.log")
