from flask import Flask, jsonify, render_template_string
import json

app = Flask(__name__)

LOG_FILE = "logs/firewall_logs.json"


def load_logs():
    try:
        with open(LOG_FILE, "r") as file:
            return json.load(file)
    except Exception:
        return []


@app.route("/")
def home():
    logs = load_logs()

    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>PyShield SOC Dashboard</title>

        <!-- Auto refresh every 5 seconds -->
        <meta http-equiv="refresh" content="5">

        <style>
            body {
                font-family: Arial, sans-serif;
                background-color: #0f172a;
                color: white;
                margin: 30px;
            }

            h1 {
                color: #38bdf8;
            }

            h3 {
                color: #cbd5e1;
            }

            table {
                border-collapse: collapse;
                width: 100%;
                margin-top: 20px;
            }

            th, td {
                border: 1px solid #334155;
                padding: 10px;
                text-align: center;
            }

            th {
                background-color: #1e293b;
            }

            tr:nth-child(even) {
                background-color: #172554;
            }

            .allowed {
                color: #22c55e;
                font-weight: bold;
            }

            .blocked {
                color: #ef4444;
                font-weight: bold;
            }

            .low {
                color: #22c55e;
                font-weight: bold;
            }

            .medium {
                color: #facc15;
                font-weight: bold;
            }

            .high {
                color: #f97316;
                font-weight: bold;
            }

            .critical {
                color: white;
                background-color: #b91c1c;
                font-weight: bold;
            }
        </style>
    </head>

    <body>

        <h1>🛡 PyShield SOC Dashboard</h1>
        <h3>Live Firewall Monitoring (Auto Refresh Every 5 Seconds)</h3>

        <table>

            <tr>
                <th>Time</th>
                <th>Source IP</th>
                <th>Destination IP</th>
                <th>Port</th>
                <th>Protocol</th>
                <th>Action</th>
                <th>Reason</th>
                <th>Severity</th>
            </tr>
    """

    # Display latest 20 logs (newest first)
    for log in logs[-20:][::-1]:

        severity = log.get("severity", "LOW")
        action = log.get("action", "")

        action_class = "blocked" if action == "BLOCKED" else "allowed"

        html += f"""
            <tr>
                <td>{log.get('time')}</td>
                <td>{log.get('src_ip')}</td>
                <td>{log.get('dst_ip')}</td>
                <td>{log.get('port')}</td>
                <td>{log.get('protocol')}</td>
                <td class="{action_class}">{action}</td>
                <td>{log.get('reason')}</td>
                <td class="{severity.lower()}">{severity}</td>
            </tr>
        """

    html += """
        </table>

        <p style="margin-top:20px;">
            Dashboard updates automatically every 5 seconds.
        </p>

    </body>
    </html>
    """

    return render_template_string(html)


@app.route("/api/logs")
def api_logs():
    return jsonify(load_logs())


if __name__ == "__main__":
    app.run(debug=True, port=5000)