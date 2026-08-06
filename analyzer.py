import re
import csv
from collections import Counter

# ----------------------------------
# Configuration
# ----------------------------------
LOG_FILE = "sample_logs/access.log"
CSV_REPORT = "reports/security_report.csv"

# Detection patterns
SQLI_PATTERN = re.compile(r"(%27|union\\+select|or\\+1%3D1|%23)", re.IGNORECASE)
XSS_PATTERN = re.compile(r"(%3Cscript%3E|alert%28|onerror=|onload=|%3Csvg)", re.IGNORECASE)
BRUTE_PATTERN = re.compile(r"/DVWA/vulnerabilities/brute/", re.IGNORECASE)

# Counters
ip_counter = Counter()
attack_target_counter = Counter()

sqli_count = 0
xss_count = 0
bruteforce_count = 0
total_events = 0

# ----------------------------------
# Log Processing
# ----------------------------------
with open(LOG_FILE, "r", encoding="utf-8") as file:
    for line in file:
        total_events += 1

        # Extract IP address
        ip = line.split()[0]
        ip_counter[ip] += 1

        # Extract request URI
        request_match = re.search(r'"(GET|POST) ([^ ]+) HTTP', line)
        if request_match:
            request_uri = request_match.group(2)
        else:
            request_uri = ""

        # Count attack targets
        if "/DVWA/" in request_uri:
            base_uri = request_uri.split("?")[0]
            attack_target_counter[base_uri] += 1

        # Detect SQL Injection
        if SQLI_PATTERN.search(request_uri):
            sqli_count += 1

        # Detect XSS
        if XSS_PATTERN.search(request_uri):
            xss_count += 1

        # Detect Brute Force
        if BRUTE_PATTERN.search(request_uri):
            bruteforce_count += 1

# ----------------------------------
# Print Report
# ----------------------------------
print("=== Security Log Analysis Report ===\n")

print(f"Total Events: {total_events}")
print(f"SQL Injection Attempts: {sqli_count}")
print(f"XSS Attempts: {xss_count}")
print(f"Brute Force Attempts: {bruteforce_count}\n")

print("Top Attacking IPs:")
for ip, count in ip_counter.most_common(5):
    print(f"{ip} : {count}")

print("\\nTop Attack Targets:")
for target, count in attack_target_counter.most_common(5):
    print(f"{target} : {count}")

# ----------------------------------
# Generate CSV Report
# ----------------------------------
with open(CSV_REPORT, "w", newline="") as csvfile:
    writer = csv.writer(csvfile)

    writer.writerow(["Attack Type", "Count"])
    writer.writerow(["SQL Injection", sqli_count])
    writer.writerow(["XSS", xss_count])
    writer.writerow(["Brute Force", bruteforce_count])
    writer.writerow(["Total Events", total_events])

print(f"\nCSV report generated successfully: {CSV_REPORT}")
