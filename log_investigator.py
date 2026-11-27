# log_investigator.py
# COMP H2702 Scripting for Cybersecurity - Individual Project
# Scenario A: Security Log Investigation
# Aaron Collier Jordan - A00039163
#
# Reads firewall.log and authentication.log, skips any broken lines,
# counts the important events and gives each suspicious IP a risk level.
# The summary is printed and saved to output/summary.txt and output/findings.csv

import csv
import os
import re

# find the data folder next to this script so it works from any directory
BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
OUTPUT = os.path.join(BASE, "output")

# limits used for the risk score (can be changed here)
FAILED_LIMIT = 10      # failed logins before an IP looks like brute force
BLOCKED_LIMIT = 20     # blocked connections before an IP is flagged
PORT_SCAN_LIMIT = 10   # different ports blocked before it looks like a port scan


def load_data(filename):
    path = os.path.join(DATA, filename)
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.readlines()
    except FileNotFoundError:
        print("ERROR: could not find", filename)
    except OSError as e:
        print("ERROR: could not read", filename, "-", e)
    return None


def is_ip(text):
    return re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", text) is not None


def is_time(text):
    return re.match(r"^\d{2}:\d{2}:\d{2}$", text) is not None


def split_line(line, keys):
    # turns "date time action key=value key=value ..." into a dictionary
    # returns None if the line does not have the right layout
    parts = line.split()
    if len(parts) != 3 + len(keys):
        return None
    entry = {"date": parts[0], "time": parts[1], "action": parts[2]}
    for i in range(len(keys)):
        field = parts[3 + i]
        if not field.startswith(keys[i] + "=") or field == keys[i] + "=":
            return None
        entry[keys[i]] = field.split("=")[1]
    return entry


def count(counts, key):
    if key not in counts:
        counts[key] = 0
    counts[key] += 1


def top(counts, n=5):
    return sorted(counts, key=counts.get, reverse=True)[:n]


def analyse_firewall(lines):
    results = {"allowed": 0, "blocked": 0, "sources": {}, "blocked_ips": {},
               "blocked_ports": {}, "ports_per_ip": {}, "bad_lines": []}
    line_no = 0
    for line in lines:
        line_no += 1
        entry = split_line(line, ["src", "dst", "proto", "port", "bytes"])

        # skip any line that is broken or has a value that does not make sense
        if entry is None:
            results["bad_lines"].append((line_no, line.strip()))
            continue
        if (not is_time(entry["time"]) or entry["action"] not in ["ALLOWED", "BLOCKED"]
                or not is_ip(entry["src"]) or not is_ip(entry["dst"])
                or not entry["port"].isdigit()):
            results["bad_lines"].append((line_no, line.strip()))
            continue

        count(results["sources"], entry["src"])
        if entry["action"] == "ALLOWED":
            results["allowed"] += 1
        else:
            results["blocked"] += 1
            ip = entry["src"]
            count(results["blocked_ips"], ip)
            count(results["blocked_ports"], entry["port"])
            # keep a list of the different ports each IP was blocked on
            if ip not in results["ports_per_ip"]:
                results["ports_per_ip"][ip] = []
            if entry["port"] not in results["ports_per_ip"][ip]:
                results["ports_per_ip"][ip].append(entry["port"])
    return results


def analyse_auth(lines):
    results = {"events": {}, "failed_ips": {}, "failed_users": {}, "locked": [],
               "success_after_fail": [], "bad_lines": []}
    event_types = ["LOGIN_SUCCESS", "LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGOUT"]
    failed_before = []   # IPs that have already had a failed login
    line_no = 0
    for line in lines:
        line_no += 1
        entry = split_line(line, ["user", "src", "host", "method"])

        if entry is None:
            results["bad_lines"].append((line_no, line.strip()))
            continue
        if not is_time(entry["time"]) or entry["action"] not in event_types or not is_ip(entry["src"]):
            results["bad_lines"].append((line_no, line.strip()))
            continue

        event = entry["action"]
        count(results["events"], event)
        if event == "LOGIN_FAILED":
            count(results["failed_ips"], entry["src"])
            count(results["failed_users"], entry["user"])
            if entry["src"] not in failed_before:
                failed_before.append(entry["src"])
        elif event == "ACCOUNT_LOCKED":
            results["locked"].append(entry)
        elif event == "LOGIN_SUCCESS" and entry["src"] in failed_before:
            # a successful login from an IP that failed earlier
            results["success_after_fail"].append(entry)
    return results


def get_score(finding):
    return finding["score"]


def calculate_risk(fw, auth, suspicious):
    findings = []
    checked = []
    for ip in list(fw["blocked_ips"]) + list(auth["failed_ips"]):
        if ip in checked:
            continue
        checked.append(ip)

        failed = auth["failed_ips"].get(ip, 0)
        blocked = fw["blocked_ips"].get(ip, 0)
        ports = len(fw["ports_per_ip"].get(ip, []))
        score = 0
        reasons = []

        if failed >= FAILED_LIMIT:
            score += 2
            reasons.append(f"{failed} failed logins (possible brute force)")

        locks = 0
        for e in auth["locked"]:
            if e["src"] == ip:
                locks += 1
        if locks > 0:
            score += 2
            reasons.append(f"caused {locks} account lockouts")

        if failed >= FAILED_LIMIT:
            for e in auth["success_after_fail"]:
                if e["src"] == ip:
                    score += 3
                    reasons.append(f"logged in as {e['user']} on {e['host']} at {e['date']} {e['time']} "
                                   f"after failing (possible compromise)")
                    break

        if blocked >= BLOCKED_LIMIT:
            score += 2
            reasons.append(f"{blocked} blocked connections")

        if ports >= PORT_SCAN_LIMIT:
            score += 2
            reasons.append(f"blocked on {ports} different ports (possible port scan)")

        if ip in suspicious:
            score += 1
            reasons.append("on the suspicious IP list")

        if score >= 5:
            level = "HIGH"
        elif score >= 3:
            level = "MEDIUM"
        elif score > 0:
            level = "LOW"
        else:
            continue   # nothing unusual about this IP

        findings.append({"ip": ip, "score": score, "level": level, "failed": failed,
                         "blocked": blocked, "ports": ports, "reasons": reasons})

    # highest score first
    findings.sort(key=get_score, reverse=True)
    return findings


def generate_report(fw, auth, findings, fw_total, auth_total):
    report = []
    report.append("SECURITY LOG INVESTIGATION SUMMARY")
    report.append("==================================")
    report.append(f"firewall.log: {fw_total} lines, {len(fw['bad_lines'])} bad lines skipped")
    report.append(f"authentication.log: {auth_total} lines, {len(auth['bad_lines'])} bad lines skipped")

    report.append("")
    report.append("FIREWALL")
    report.append(f"Allowed: {fw['allowed']}   Blocked: {fw['blocked']}")
    report.append(f"Unique source IPs: {len(fw['sources'])}")
    report.append("Top blocked source IPs:")
    for ip in top(fw["blocked_ips"]):
        report.append(f"  {ip}: {fw['blocked_ips'][ip]}")
    report.append("Most blocked ports:")
    for port in top(fw["blocked_ports"]):
        report.append(f"  port {port}: {fw['blocked_ports'][port]}")

    report.append("")
    report.append("AUTHENTICATION")
    report.append(f"Successful logins: {auth['events'].get('LOGIN_SUCCESS', 0)}   "
                  f"Failed logins: {auth['events'].get('LOGIN_FAILED', 0)}   "
                  f"Account locks: {auth['events'].get('ACCOUNT_LOCKED', 0)}")
    report.append("Top failed login IPs:")
    for ip in top(auth["failed_ips"]):
        report.append(f"  {ip}: {auth['failed_ips'][ip]}")
    report.append("Most targeted usernames:")
    for user in top(auth["failed_users"]):
        report.append(f"  {user}: {auth['failed_users'][user]}")
    report.append("Account lockouts:")
    for e in auth["locked"]:
        report.append(f"  {e['date']} {e['time']} user={e['user']} src={e['src']} host={e['host']}")

    report.append("")
    report.append("FINDINGS (highest risk first)")
    if len(findings) == 0:
        report.append("No suspicious IPs found")
    rank = 1
    for f in findings:
        report.append(f"{rank}. [{f['level']}] {f['ip']} (score {f['score']})")
        for reason in f["reasons"]:
            report.append(f"     - {reason}")
        rank += 1

    report.append("")
    report.append("BAD LINES SKIPPED")
    for line_no, text in fw["bad_lines"]:
        report.append(f"  firewall.log line {line_no}: {text}")
    for line_no, text in auth["bad_lines"]:
        report.append(f"  authentication.log line {line_no}: {text}")
    return report


def save_report(report, findings):
    try:
        os.makedirs(OUTPUT, exist_ok=True)
        with open(os.path.join(OUTPUT, "summary.txt"), "w", encoding="utf-8") as f:
            for line in report:
                f.write(line + "\n")
        with open(os.path.join(OUTPUT, "findings.csv"), "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["rank", "ip", "level", "score", "failed_logins",
                             "blocked", "ports_blocked", "reasons"])
            rank = 1
            for finding in findings:
                writer.writerow([rank, finding["ip"], finding["level"], finding["score"],
                                 finding["failed"], finding["blocked"], finding["ports"],
                                 "; ".join(finding["reasons"])])
                rank += 1
        print("\nSaved output/summary.txt and output/findings.csv")
    except OSError as e:
        print("ERROR: could not save the report -", e)


def main():
    fw_lines = load_data("firewall.log")
    auth_lines = load_data("authentication.log")

    # keep going if one log is missing, stop if both are
    if fw_lines is None and auth_lines is None:
        print("ERROR: no log files could be read, stopping")
        return
    if fw_lines is None:
        print("WARNING: carrying on with the authentication log only")
        fw_lines = []
    if auth_lines is None:
        print("WARNING: carrying on with the firewall log only")
        auth_lines = []

    suspicious = []
    ip_list = load_data("suspicious_ips.txt")
    if ip_list is None:
        print("WARNING: carrying on without the suspicious IP list")
    else:
        for line in ip_list:
            if line.strip() != "":
                suspicious.append(line.strip())

    fw = analyse_firewall(fw_lines)
    auth = analyse_auth(auth_lines)
    findings = calculate_risk(fw, auth, suspicious)

    report = generate_report(fw, auth, findings, len(fw_lines), len(auth_lines))
    for line in report:
        print(line)
    save_report(report, findings)


if __name__ == "__main__":
    main()
