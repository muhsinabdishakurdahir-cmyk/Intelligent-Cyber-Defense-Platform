import json
import random
import time
from datetime import datetime, timedelta

def generate_logs(num_entries=100, output_file='data/logs.json'):
    ips = [f"192.168.1.{i}" for i in range(1, 21)]
    users = ["admin", "user1", "user2", "guest", "dev"]
    resources = ["/api/login", "/dashboard", "/settings", "/admin", "/home"]
    event_types = ["login", "access", "logout"]

    logs = []
    start_time = datetime.now() - timedelta(hours=1)

    for i in range(num_entries):
        log_time = start_time + timedelta(seconds=i * 30)

        # Normal behavior
        ip = random.choice(ips)
        user = random.choice(users)
        event = random.choice(event_types)
        resource = random.choice(resources)
        status = "success" if random.random() > 0.1 else "failure"

        logs.append({
            "timestamp": log_time.isoformat(),
            "source_ip": ip,
            "user": user,
            "event_type": event,
            "status": status,
            "resource": resource
        })

    # Add some malicious patterns: Brute force
    attacker_ip = "10.0.0.50"
    for i in range(25):
        log_time = start_time + timedelta(minutes=10, seconds=i)
        logs.append({
            "timestamp": log_time.isoformat(),
            "source_ip": attacker_ip,
            "user": "admin",
            "event_type": "login",
            "status": "failure",
            "resource": "/api/login"
        })

    # Add some malicious patterns: Unusual resource access
    scanner_ip = "172.16.0.5"
    for i in range(10):
        log_time = start_time + timedelta(minutes=20, seconds=i*2)
        logs.append({
            "timestamp": log_time.isoformat(),
            "source_ip": scanner_ip,
            "user": "unknown",
            "event_type": "access",
            "status": "failure",
            "resource": f"/hidden_path_{i}"
        })

    # Sort logs by timestamp
    logs.sort(key=lambda x: x['timestamp'])

    with open(output_file, 'w') as f:
        json.dump(logs, f, indent=4)
    print(f"Generated {len(logs)} logs in {output_file}")

if __name__ == "__main__":
    generate_logs()
