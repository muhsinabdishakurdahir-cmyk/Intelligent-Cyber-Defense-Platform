import json
import os

class LogIngestor:
    def __init__(self, file_path):
        self.file_path = file_path

    def ingest_logs(self):
        if not os.path.exists(self.file_path):
            print(f"Error: {self.file_path} not found.")
            return []

        try:
            with open(self.file_path, 'r') as f:
                logs = json.load(f)
                return logs
        except Exception as e:
            print(f"Error reading logs: {e}")
            return []

if __name__ == "__main__":
    # Test ingestion
    ingestor = LogIngestor('data/logs.json')
    logs = ingestor.ingest_logs()
    print(f"Ingested {len(logs)} logs.")
