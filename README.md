# Bug Bounty Recon Tool

A powerful, automated reconnaissance wrapper designed for Bug Bounty hunters. This script automates the funnel from passive discovery to live host detection and vulnerability identification.

## 🚀 Features

- **Phase 1: Passive Recon**
  - Subdomain enumeration via `subfinder` and `crt.sh`.
  - URL discovery and archiving via `gau`.
  - Pattern matching for "juicy" URLs (APIs, Admin panels, etc.).
- **Phase 2: Active DNS Resolution**
  - Fast resolution using `dnsx`.
  - Optional brute-forcing with `puredns`.
  - IP extraction for infrastructure mapping.
- **Phase 3: Live Host Detection**
  - Full HTTP probing with `httpx`.
  - Technology detection and status code categorization.
  - Automatic identification of potential auth bypasses (403/401) and admin panels.

## 📋 Prerequisites

Ensure you have the following tools installed and in your PATH:

- [Go](https://golang.org/doc/install)
- [subfinder](https://github.com/projectdiscovery/subfinder)
- [gau](https://github.com/lc/gau)
- [dnsx](https://github.com/projectdiscovery/dnsx)
- [httpx](https://github.com/projectdiscovery/httpx)
- [puredns](https://github.com/d3mondev/puredns) (Optional, for brute-forcing)

## 🛠️ Installation

```bash
# Clone the repository
git clone <your-repo-ssh-url>
cd bugbounty

# Install dependencies (Go tools)
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

## 📖 Usage

### Single Domain
```bash
python3 recon.py -d example.com
```

### Multiple Domains from File
```bash
python3 recon.py -f targets.txt
```

### Advanced Options
```bash
# Run specific phases
python3 recon.py -d example.com --phases passive dns

# Enable brute-forcing and custom rate limits
python3 recon.py -d example.com --brute --rate-limit 100 --threads 30
```

## 📂 Output Structure
The script creates a timestamped directory for each run:
- `subs_all_passive.txt`: All unique subdomains found.
- `live_hosts.txt`: Human-readable list of live hosts with tech and titles.
- `urls_juicy.txt`: Potential high-value endpoints.
- `recon_summary.md`: A high-level report of all findings.

## ⚖️ License
This project is for educational and ethical security testing purposes only.
