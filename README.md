# VulScan

A powerful, multi-threaded Python-based vulnerability scanner with a premium web-based dashboard for discovery and assessment.

## Features

- **Modern Web Dashboard**: A sleek, dark-themed "Glassmorphism" UI for easy scanning and result visualization.
- **Multi-threaded Port Scanning**: Rapidly scans target hosts for open ports.
- **Service Mapping**: Automatically maps port numbers to standard IANA service names.
- **Banner Grabbing**: Intercepts initial service headers to identify running software.
- **Intelligent Software Detection**: Uses regex heuristics to extract software names and versions.
- **CVE Integration**: Queries the NIST National Vulnerability Database (NVD) using **CPE 2.3** matching for highly accurate vulnerability reporting.
- **Weak Service Alerts**: Flags unencrypted protocols like HTTP, Telnet, and FTP.
- **JSON Output**: Save detailed scan results to a structured JSON file.
- **Debug Mode**: Detailed error logging to troubleshoot connection issues.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Geo topology uses the system `traceroute` (or `tracepath`); install one for the Geo tab's hop list.

## Usage

**Web dashboard** (listens on localhost only):

```bash
python app.py
# open http://127.0.0.1:5000
```

**CLI:**

```bash
python scanner.py scanme.nmap.org                 # top ports
python scanner.py 192.168.1.10 -p 22,80,8000-8100 # list and ranges
python scanner.py 192.168.1.10 -p all -t 100      # all 65535 ports (CLI only)
python scanner.py scanme.nmap.org -o report.json  # save JSON report
```

## Risk scoring

Each open port scores `base x port exposure`, capped at 10. The base is the highest CVSS score found; with no CVEs it is 3.0, or 5.0 for plaintext services (FTP, Telnet, HTTP, POP3, IMAP, MySQL). The overall score is 60% the worst port plus 40% the average.

## Tests

```bash
python -m unittest -v
```

## Disclaimer

**This tool is for educational and authorized security testing purposes only.**
Unauthorized scanning of systems you do not own or have explicit permission to test is illegal and unethical. The author is not responsible for any misuse or damage caused by this tool.

## License

This project is open-source. Feel free to use and modify it.
