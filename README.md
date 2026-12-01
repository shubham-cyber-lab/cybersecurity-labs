# Cyber Security & Defensive Automation Labs

Hands-on cybersecurity practice, network traffic inspection, vulnerability assessment labs, and Python defensive automation scripts maintained by **Shubham Prakash**.

## Background & Training
* **Pursuing:** AI-Powered Cybersecurity Mastery (6-Month Certificate Program) — IIT Madras
* **Completed:** Ethical Hacking & Cyber Security Course — Indian Cyber Security Solutions (ICSS)
* **Focus Areas:** Threat detection, log analysis, network & web vulnerability assessment, defensive security scripting, and isolated virtualized lab setups.

## Tools & Environment
* **Security & Recon Tools:** Wireshark, Nmap, Metasploit, Nikto, Gobuster, ADB & Logcat
* **Scripting & Backend:** Python, SQLite, Streamlit, Flask
* **OS & Virtualization:** Kali Linux, Ubuntu Linux, Windows, Oracle VirtualBox, Genymotion

## Included Scripts & Labs
* **Log Analyzer & Suspicious IP Checker (`log_analyzer.py`):** A Python script that scans text/authentication logs, extracts valid IPv4 addresses, detects failed/unauthorized access patterns, and flags IP addresses meeting a configurable threshold.
  * **Features:** Counts total scanned lines, tracks suspicious events, lists top observed IPs, flags high-frequency failed-access IPs, and exports results to `security_log_report.json`.
  * **Usage:** Run `python log_analyzer.py` (creates a `sample_auth.log` file on first run if not present and writes `security_log_report.json`).

## Repository Structure
* `log_analyzer.py` — Python log parser and suspicious IP detection script
* `network-and-vapt-notes/` — Lab notes and methodology summaries for packet inspection and vulnerability checks
* `mobile-and-vm-labs/` — Isolated virtual machine configurations and Android log analysis notes

> *Note: All testing and lab exercises are conducted strictly in authorized, isolated environments for learning and defensive security research.*
