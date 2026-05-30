from collections import defaultdict
import statistics

class AnomalyDetector:
    def __init__(self, sensitivity=2.0):
        self.sensitivity = sensitivity

    def detect_volume_anomaly(self, logs):
        """
        Detects IPs with unusually high request volume using Z-score.
        """
        ip_counts = defaultdict(int)
        for log in logs:
            ip_counts[log.get('source_ip')] += 1

        if not ip_counts:
            return []

        counts = list(ip_counts.values())
        if len(counts) < 2:
            return []

        mean_val = statistics.mean(counts)
        stdev_val = statistics.stdev(counts)

        if stdev_val == 0:
            return []

        anomalies = []
        for ip, count in ip_counts.items():
            z_score = (count - mean_val) / stdev_val
            if z_score > self.sensitivity:
                anomalies.append({
                    "type": "Anomaly: High Traffic Volume",
                    "source_ip": ip,
                    "details": f"IP volume {count} is significantly above average (Z-score: {z_score:.2f})"
                })

        return anomalies

    def analyze(self, logs):
        return self.detect_volume_anomaly(logs)
