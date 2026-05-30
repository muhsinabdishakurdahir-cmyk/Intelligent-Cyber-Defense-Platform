import json
import datetime
import os

class HTMLReporter:
    def __init__(self, output_path='data/dashboard.html'):
        self.output_path = output_path

    def generate(self, logs, threats, actions):
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Calculate some stats
        total_logs = len(logs)
        total_threats = len(threats)
        critical_threats = len([t for t in threats if "Brute Force" in t['type'] or "Injected" in t['type']])

        threat_rows = ""
        for t in threats:
            severity = "danger" if ("Brute Force" in t['type'] or "Injected" in t['type']) else "warning"
            threat_rows += f"""
            <tr class="table-{severity}">
                <td>{t.get('type')}</td>
                <td>{t.get('source_ip')}</td>
                <td>{t.get('details')}</td>
            </tr>
            """

        action_rows = ""
        for a in actions:
            action_rows += f"""
            <tr>
                <td>{a.get('timestamp')}</td>
                <td>{a.get('ip')}</td>
                <td>{a.get('threat_type')}</td>
                <td>{a.get('action')}</td>
                <td><span class="badge bg-{'danger' if a.get('severity') == 'CRITICAL' else 'warning' if a.get('severity') == 'WARNING' else 'info'}">{a.get('severity')}</span></td>
            </tr>
            """

        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ICDP Security Dashboard</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body {{ background-color: #f8f9fa; }}
        .card {{ margin-bottom: 20px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
        .header {{ background-color: #212529; color: white; padding: 20px 0; margin-bottom: 30px; }}
        .stat-card {{ text-align: center; padding: 20px; }}
        .stat-value {{ font-size: 2.5rem; font-weight: bold; }}
    </style>
</head>
<body>
    <div class="header">
        <div class="container">
            <h1>Intelligent Cyber Defense Platform (ICDP)</h1>
            <p class="mb-0">Security Status Dashboard | Last Updated: {now}</p>
        </div>
    </div>

    <div class="container">
        <div class="row">
            <div class="col-md-4">
                <div class="card stat-card bg-primary text-white">
                    <div class="stat-value">{total_logs}</div>
                    <div>Logs Processed</div>
                </div>
            </div>
            <div class="col-md-4">
                <div class="card stat-card bg-warning text-dark">
                    <div class="stat-value">{total_threats}</div>
                    <div>Threats Detected</div>
                </div>
            </div>
            <div class="col-md-4">
                <div class="card stat-card bg-danger text-white">
                    <div class="stat-value">{critical_threats}</div>
                    <div>Critical Incidents</div>
                </div>
            </div>
        </div>

        <div class="row">
            <div class="col-md-12">
                <div class="card">
                    <div class="card-header bg-dark text-white">Detected Threats</div>
                    <div class="card-body">
                        <div class="table-responsive">
                            <table class="table table-hover">
                                <thead>
                                    <tr>
                                        <th>Threat Type</th>
                                        <th>Source IP</th>
                                        <th>Details</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {threat_rows if threat_rows else "<tr><td colspan='3' class='text-center'>No threats detected</td></tr>"}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="row">
            <div class="col-md-12">
                <div class="card">
                    <div class="card-header bg-dark text-white">Response History</div>
                    <div class="card-body">
                        <div class="table-responsive">
                            <table class="table table-striped">
                                <thead>
                                    <tr>
                                        <th>Timestamp</th>
                                        <th>IP Address</th>
                                        <th>Threat Type</th>
                                        <th>Action Taken</th>
                                        <th>Severity</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {action_rows if action_rows else "<tr><td colspan='5' class='text-center'>No actions taken</td></tr>"}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
        """

        with open(self.output_path, 'w') as f:
            f.write(html_content)
        print(f"[REPORTER] Dashboard generated at {self.output_path}")
