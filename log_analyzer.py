import re
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FAILED_KEYWORDS = ("failed", "invalid", "unauthorized", "denied", "401", "403")


def is_valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def analyze_logs(log_path: str, threshold: int = 3) -> dict:
    path = Path(log_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    all_ips = Counter()
    suspicious_ips = Counter()
    total_lines = 0
    matched_events = 0

    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1
            ips = [ip for ip in IPV4_PATTERN.findall(line) if is_valid_ipv4(ip)]
            for ip in ips:
                all_ips[ip] += 1

            line_lower = line.lower()
            if any(word in line_lower for word in FAILED_KEYWORDS):
                matched_events += 1
                for ip in ips:
                    suspicious_ips[ip] += 1

    flagged = {
        ip: count for ip, count in suspicious_ips.items() if count >= threshold
    }

    return {
        "analyzed_at": datetime.now().isoformat(timespec="seconds"),
        "source_file": str(path),
        "total_lines": total_lines,
        "suspicious_events": matched_events,
        "top_ips": dict(all_ips.most_common(10)),
        "flagged_ips_threshold": threshold,
        "flagged_ips": flagged,
    }


def save_report(report: dict, output_path: str = "security_log_report.json") -> None:
    with open(output_path, "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2)


if __name__ == "__main__":
    sample_file = "sample_auth.log"

    if not Path(sample_file).exists():
        with open(sample_file, "w", encoding="utf-8") as sample:
            sample.write(
                "Dec 01 09:10:01 lab-vm sshd: Failed password for invalid user admin from 192.168.1.45 port 51234\n"
                "Dec 01 09:10:04 lab-vm sshd: Failed password for invalid user root from 192.168.1.45 port 51238\n"
                "Dec 01 09:10:07 lab-vm sshd: Failed password for admin from 192.168.1.45 port 51240\n"
                "Dec 01 09:11:12 lab-vm sshd: Accepted publickey for analyst from 192.168.1.10 port 49812\n"
                "Dec 01 09:12:00 lab-vm web: GET /login 401 from 10.0.0.23\n"
            )

    result = analyze_logs(sample_file, threshold=3)
    save_report(result)

    print("Total lines scanned:", result["total_lines"])
    print("Suspicious events found:", result["suspicious_events"])
    print("Flagged IPs (threshold >= 3):", result["flagged_ips"])
    print("Report saved to security_log_report.json")
