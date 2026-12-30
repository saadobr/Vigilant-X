<div align="center">

# Vigilant-X

**Autonomous Threat Intelligence & Active Incident Response Engine**

*A defensive, interactive CLI tool for SSH log forensics, real-time Threat Intelligence enrichment, and Linux kernel-level mitigation via `iptables`.*

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://www.kernel.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f?style=for-the-badge)](LICENSE)
[![Focus: SecOps](https://img.shields.io/badge/SecOps-Active%20Defense-d73a4a?style=for-the-badge)](#architecture--security)

[Overview](#overview) • [Key Features](#key-features) • [Screenshots](#screenshots) • [Installation](#installation) • [Usage](#usage) • [Architecture & Security](#architecture--security) • [Project Structure](#project-structure) • [Author](#author)

</div>

---

## Overview

**Vigilant-X** is a defensive cybersecurity tool built to automate the detection of SSH brute-force attacks (`Failed password` / `Invalid user` events), enrich suspicious IP addresses with geolocated Threat Intelligence, and execute immediate network isolation countermeasures at the Linux kernel level using `iptables`.

Designed around a **SecOps & Interactive Incident Response** workflow, Vigilant-X enables security analysts to inspect authentication logs rapidly, assess threat origins, export structured audit reports, and selectively or globally drop hostile IPs in real time.

---

## Key Features

- **Host-Based SSH Log Forensics**: Parses SSH authentication logs to detect and count failed login attempts (`Failed password` and `Invalid user` patterns).
- **ReDoS-Resistant Pattern Matching**: Uses a linear-time regular expression without nested quantifiers to safely process large log files without catastrophic backtracking.
- **Automated Threat Intelligence Enrichment**: Queries the [ipinfo.io](https://ipinfo.io/) REST API to retrieve country, city, and ISP/ASN metadata for each flagged public IP while automatically filtering out private (RFC 1918), loopback, and reserved ranges.
- **Interactive Active Defense Interface**: Lets the operator isolate specific targets by index (e.g., `1 3`), block all detected threats at once (`all`), or exit without modifying firewall rules.
- **Native Kernel-Level Mitigation**: Applies stealth `iptables -A INPUT -s <IP> -j DROP` rules directly without requiring external firewall wrappers.
- **Structured Report Export**: Exports incident findings to `.json` or `.csv` (`-o` / `--output`) for auditing, SIEM ingestion, or incident documentation.
- **Built-in Simulation Dataset**: Ships with `test.log` (423 lines of simulated SSH telemetry) so you can safely test detection and reporting without touching production logs.

---

## Screenshots

### Incident Report & Interactive Active Defense
Running `python3 Vigilant-X.py test.log` parses the dataset, enriches flagged IPs with Threat Intelligence, displays forensics metrics, and opens the interactive mitigation prompt:

![Vigilant-X Incident Report and Interactive Active Defense](assets/vigilant-x-demo.jpg)

### Kernel Firewall Verification (`iptables`) & CLI Help Menu
Verifying the applied `DROP` rule in the `INPUT` chain (`sudo iptables -L INPUT -n --line-numbers`) alongside the built-in `--help` menu:

![Vigilant-X iptables Rule and Help Menu](assets/iptables-and-help.jpg)

---

## Installation

### Prerequisites

- **Operating System**: Linux (Kali Linux, Ubuntu, Debian, RHEL, etc.)
- **Python**: 3.8 or higher
- **Privileges**: `sudo` / root access (required to apply `iptables` rules; read-only log analysis works without root on readable files)

### Setup

```bash
git clone https://github.com/saadobr/Vigilant-X.git
cd Vigilant-X
pip3 install colorama requests
```

---

## Usage

### Quick Start (Demo Dataset)

```bash
sudo python3 Vigilant-X.py test.log
```

### CLI Options

| Flag | Argument | Default | Description |
| :--- | :--- | :--- | :--- |
| `logfile` | `PATH` | *(required)* | Path to the target SSH log file (e.g., `test.log` or `/var/log/auth.log`) |
| `-t`, `--threshold` | `INT` | `3` | Minimum number of failed login attempts required to flag an IP |
| `-o`, `--output` | `FILE` | `None` | Export threat intelligence report to a `.json` or `.csv` file |
| `-h`, `--help` | — | — | Display the help menu and exit |

### Examples

```bash
# Flag only IPs with 5 or more failed attempts
sudo python3 Vigilant-X.py test.log -t 5

# Export findings to a JSON report
sudo python3 Vigilant-X.py test.log -o report.json

# Export findings to a CSV report
sudo python3 Vigilant-X.py test.log -o report.csv

# Analyze system SSH logs on Debian/Ubuntu/Kali
sudo python3 Vigilant-X.py /var/log/auth.log -t 5 -o incident_report.json

# Display the help menu
python3 Vigilant-X.py --help
```

### Interactive Defense Commands

Once the scan completes and threats are listed, Vigilant-X prompts for an action:

```text
[s4yem@Vigilant-X] Select action ->
```

| Input | Action |
| :--- | :--- |
| `1` or `1 3` | Block the specified target IP(s) by their alert index |
| `all` | Drop all flagged public IPs immediately |
| `Enter` | Skip mitigation and exit cleanly |

Verify active firewall rules at any time:

```bash
sudo iptables -L INPUT -n --line-numbers
```

---

## Architecture & Security

- **Input & File Validation**: Verifies that the target log path exists and points to a regular file (`os.path.isfile`) before reading, with graceful handling for missing files and permission errors.
- **Command Injection Prevention**: Invokes `iptables` via `subprocess.run` using explicit argument lists (without `shell=True`), preventing shell injection.
- **Private Network Safeguard**: Validates addresses with Python's `ipaddress` module to prevent external API lookups or accidental `iptables` lockouts on loopback, private (RFC 1918), or reserved subnets.
- **Stealth Network Mitigation**: Uses `DROP` rather than `REJECT` so packets from hostile sources are silently discarded without sending ICMP/TCP responses back to attackers.

---

## Project Structure

```text
Vigilant-X/
├── assets/
│   ├── vigilant-x-demo.jpg     # Incident report & interactive defense screenshot
│   └── iptables-and-help.jpg   # iptables rule verification & --help menu screenshot
├── Vigilant-X.py               # Main log forensics, threat intel & active defense engine
├── test.log                    # Simulated SSH authentication log dataset (423 lines)
├── LICENSE                     # MIT License
└── README.md                   # Project documentation
```

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## Author

**s4yem** — Cybersecurity / SecOps & Defensive Engineering

- GitHub: [@saadobr](https://github.com/saadobr)

> *Developed for educational purposes and as a defensive cybersecurity portfolio project. Always test firewall rules in a controlled environment before deploying on production hosts.*
