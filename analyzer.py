from fastapi import FastAPI
from collections import Counter
import re

app = FastAPI(title="Log Analyzer API")

SAMPLE_LOGS = [
    '192.168.1.50 - - [26/Jun/2026] "POST /wp-login.php" 401',
    '192.168.1.50 - - [26/Jun/2026] "POST /wp-login.php" 401',
    '192.168.1.50 - - [26/Jun/2026] "POST /wp-login.php" 401',
    '192.168.1.100 - - [26/Jun/2026] "GET /index.html" 200',
    '192.168.1.50 - - [26/Jun/2026] "POST /wp-login.php" 401',
    '192.168.1.75 - - [26/Jun/2026] "GET /admin" 403',
    '192.168.1.50 - - [26/Jun/2026] "POST /wp-login.php" 401',
    '192.168.1.75 - - [26/Jun/2026] "GET /admin" 403',
    '192.168.1.50 - - [26/Jun/2026] "POST /wp-login.php" 401',
    '192.168.1.75 - - [26/Jun/2026] "GET /admin" 403',
]
def analyze_logs(logs: list[str], threshold: int = 3) -> dict:
    ip_pattern = re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
    failed_attempts =[]

    for log in logs:
        if '401' in log or '403' in log:
            ip = ip_pattern.search(log)
            if ip:
                failed_attempts.append(ip.group())

    ip_counts = Counter(failed_attempts)
    suspicious = {}
    for ip, count in ip_counts.items():
        if count >= threshold:
            suspicious[ip] = count

    return {
        "total_logs": len(logs),
        "suspicious_ips": suspicious,
        "threat_level": "HIGH" if suspicious else "LOW"
    }

@app.get("/analyze")
def analyze():
    result = analyze_logs(SAMPLE_LOGS)
    return result

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)