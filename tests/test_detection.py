import unittest
from src.threat_detection.detector import ThreatDetector
from src.threat_detection.anomaly_detector import AnomalyDetector

class TestDetection(unittest.TestCase):
    def setUp(self):
        self.detector = ThreatDetector(failure_threshold=3)
        self.anomaly_detector = AnomalyDetector(sensitivity=1.0)

    def test_brute_force_detection(self):
        logs = [
            {"source_ip": "1.1.1.1", "event_type": "login", "status": "failure"},
            {"source_ip": "1.1.1.1", "event_type": "login", "status": "failure"},
            {"source_ip": "1.1.1.1", "event_type": "login", "status": "failure"},
        ]
        threats = self.detector.detect_brute_force(logs)
        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0]['source_ip'], "1.1.1.1")
        self.assertEqual(threats[0]['type'], "Brute Force Attempt")

    def test_suspicious_access_detection(self):
        logs = [
            {"source_ip": "2.2.2.2", "resource": "/admin/config", "status": "failure"},
        ]
        threats = self.detector.detect_suspicious_access(logs)
        self.assertEqual(len(threats), 1)
        self.assertIn("Suspicious Resource Access", threats[0]['type'])

    def test_sql_injection_detection(self):
        logs = [
            {"source_ip": "3.3.3.3", "resource": "/api/user?id=1' OR '1'='1' --", "status": "success"},
        ]
        threats = self.detector.detect_suspicious_access(logs)
        self.assertEqual(len(threats), 1)
        self.assertIn("SQL Injection", threats[0]['type'])

    def test_path_traversal_detection(self):
        logs = [
            {"source_ip": "4.4.4.4", "resource": "/download?file=../../etc/passwd", "status": "success"},
        ]
        threats = self.detector.detect_suspicious_access(logs)
        self.assertEqual(len(threats), 1)
        self.assertIn("Path Traversal", threats[0]['type'])

    def test_anomaly_detection(self):
        # Generate some logs where one IP has many more entries than others
        logs = []
        for _ in range(10):
            logs.append({"source_ip": "10.10.10.10"})
        for i in range(5):
            logs.append({"source_ip": f"192.168.1.{i}"})

        anomalies = self.anomaly_detector.detect_volume_anomaly(logs)
        self.assertTrue(len(anomalies) >= 1)
        ips_detected = [a['source_ip'] for a in anomalies]
        self.assertIn("10.10.10.10", ips_detected)

if __name__ == '__main__':
    unittest.main()
