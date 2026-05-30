from collections import defaultdict
import re

class ThreatDetector:
    def __init__(self, failure_threshold=5):
        self.failure_threshold = failure_threshold
        # Common attack patterns
        self.attack_patterns = {
            "SQL Injection": re.compile(r"('|\-\-|UNION|SELECT|DROP|INSERT)", re.IGNORECASE),
            "Path Traversal": re.compile(r"(\.\.\/|\.\.\\)", re.IGNORECASE),
            "XSS Attempt": re.compile(r"(<script>|alert\(|onerror=)", re.IGNORECASE)
        }

    def detect_brute_force(self, logs):
        failed_attempts = defaultdict(int)
        threats = []

        for log in logs:
            if log.get('event_type') == 'login' and log.get('status') == 'failure':
                ip = log.get('source_ip')
                failed_attempts[ip] += 1
                if failed_attempts[ip] >= self.failure_threshold:
                    threats.append({
                        "type": "Brute Force Attempt",
                        "source_ip": ip,
                        "details": f"{failed_attempts[ip]} failed login attempts detected."
                    })

        # Deduplicate threats per IP
        unique_threats = {t['source_ip']: t for t in threats}.values()
        return list(unique_threats)

    def detect_suspicious_access(self, logs):
        threats = []
        suspicious_keywords = ["hidden", "admin", "config", "backup", ".env"]

        for log in logs:
            resource = log.get('resource', '').lower()
            source_ip = log.get('source_ip')

            # Keyword based
            if any(keyword in resource for keyword in suspicious_keywords) and log.get('status') == 'failure':
                threats.append({
                    "type": "Suspicious Resource Access",
                    "source_ip": source_ip,
                    "details": f"Failed access to sensitive resource: {resource}"
                })

            # Pattern based
            for attack_name, pattern in self.attack_patterns.items():
                if pattern.search(resource):
                    threats.append({
                        "type": f"Injected Attack: {attack_name}",
                        "source_ip": source_ip,
                        "details": f"Detected {attack_name} pattern in resource: {resource}"
                    })

        return threats

    def analyze(self, logs):
        all_threats = []
        all_threats.extend(self.detect_brute_force(logs))
        all_threats.extend(self.detect_suspicious_access(logs))
        return all_threats
