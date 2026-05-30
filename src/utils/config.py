import os

class Config:
    # Ingestion Settings
    LOG_FILE_PATH = os.getenv('ICDP_LOG_FILE', 'data/logs.json')

    # Detection Settings
    BRUTE_FORCE_THRESHOLD = int(os.getenv('ICDP_BF_THRESHOLD', 5))
    ANOMALY_SENSITIVITY = float(os.getenv('ICDP_ANOMALY_SENSITIVITY', 2.0))

    # Output Settings
    SECURITY_LOG_PATH = 'data/security_events.log'

config = Config()
