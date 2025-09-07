import os
import sqlite3
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import time
import random

app = Flask(__name__, template_folder='templates')
CORS(app)  # Enable CORS for all routes

# Database setup
DB_FILE = 'scanner_results.db'

def init_db():
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS scan_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        target_url TEXT,
                        method TEXT,
                        param TEXT,
                        payload TEXT,
                        vulnerability TEXT,
                        status INTEGER,
                        content TEXT,
                        scan_time REAL
                    )''')
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Database error: {e}")

init_db()

# Dummy payloads for different vulnerabilities
VULNERABILITY_PAYLOADS = {
    "SQL Injection": ["1' OR '1'='1", "UNION SELECT username, password FROM users", "SELECT * FROM users WHERE name = '' OR '1'='1'"],
    "XSS": ["<script>alert('XSS')</script>", "<img src=1 onerror=alert('XSS')>", "<iframe src='javascript:alert(1)'></iframe>"],
    "RCE": ["; rm -rf /", "&& cat /etc/passwd", "| whoami"],
    "LFI": ["../../etc/passwd", "..\\..\\windows\\system32\\drivers\\etc\\hosts", "../../../../boot.ini"],
    "IDOR": ["/user/1", "/order/1234", "/admin/dashboard"]
}

# Vulnerability severity levels
VULNERABILITY_SEVERITY = {
    "SQL Injection": "High",
    "XSS": "Medium",
    "RCE": "Critical",
    "LFI": "High",
    "IDOR": "Low"
}

@app.route('/')
def home():
    return render_template('ind.html')

@app.route('/scan', methods=['POST'])
def scan():
    try:
        # Get request data
        data = request.get_json()
        if not data:
            return jsonify({"error": "Invalid JSON data"}), 400

        target_url = data.get('url')
        methods = data.get('methods', [])
        params = data.get('params', [])

        # Validate input
        if not target_url:
            return jsonify({"error": "Target URL is required"}), 400

        if not isinstance(methods, list) or not isinstance(params, list):
            return jsonify({"error": "Methods and Params should be lists"}), 400

        # Simulate scanning process
        start_time = time.time()
        findings = []

        # Randomly generate dummy findings
        for method in methods:
            for param in params:
                if random.choice([True, False]):
                    vuln_type = random.choice(list(VULNERABILITY_PAYLOADS.keys()))
                    payload = random.choice(VULNERABILITY_PAYLOADS[vuln_type])
                    severity = VULNERABILITY_SEVERITY[vuln_type]
                    finding = {
                        "method": method,
                        "param": param,
                        "payload": payload,
                        "status": random.choice([200, 403, 500]),
                        "vulnerabilities": [vuln_type],
                        "severity": severity,
                        "content": f"Sample response content for {vuln_type}"
                    }
                    findings.append(finding)

        time.sleep(2)  # Simulate processing time
        scan_time = time.time() - start_time

        # Store findings in the database
        try:
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            for finding in findings:
                c.execute('''INSERT INTO scan_results (target_url, method, param, payload, vulnerability, status, content, scan_time)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                        (target_url, finding["method"], finding["param"], finding["payload"], finding["vulnerabilities"][0], finding["status"], finding["content"], scan_time))
            conn.commit()
            conn.close()
        except sqlite3.Error as e:
            return jsonify({"error": f"Database error: {e}"}), 500

        return jsonify({
            "time": scan_time,
            "requests": len(methods) * len(params),
            "findings": findings
        })
    except Exception as e:
        return jsonify({"error": f"Internal Server Error: {str(e)}"}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
