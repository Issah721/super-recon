#!/usr/bin/env python3
"""
recon.py — Bug Bounty Recon CLI
Phases: Passive Recon → Active DNS Resolution → Live Host Detection

Usage:
  python3 recon.py -d example.com
  python3 recon.py -f domains.txt
  python3 recon.py -d example.com --phases passive dns
  python3 recon.py -d example.com --rate-limit 100 --threads 30
"""

import argparse
import subprocess
import sys
import os
import json
import time
import shutil
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime

# ─────────────────────────────────────────────
# ANSI Colors
# ─────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"

def banner():
    print(f"""{C.CYAN}{C.BOLD}
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
  Bug Bounty Recon Tool — by Issah
{C.RESET}""")

def info(msg):    print(f"{C.BLUE}[*]{C.RESET} {msg}")
def success(msg): print(f"{C.GREEN}[+]{C.RESET} {msg}")
def warn(msg):    print(f"{C.YELLOW}[!]{C.RESET} {msg}")
def error(msg):   print(f"{C.RED}[✗]{C.RESET} {msg}")
def section(msg): print(f"\n{C.MAGENTA}{C.BOLD}{'─'*50}\n  {msg}\n{'─'*50}{C.RESET}")

# ─────────────────────────────────────────────
# Tool availability checks
# ─────────────────────────────────────────────
REQUIRED_TOOLS = {
    "passive": ["subfinder", "gau"],
    "dns":     ["dnsx", "puredns"],
    "live":    ["httpx"],
}

def check_tools(phases: list[str]) -> bool:
    missing = []
    for phase in phases:
        for tool in REQUIRED_TOOLS.get(phase, []):
            if not shutil.which(tool):
                missing.append(tool)
    if missing:
        warn(f"Missing tools: {', '.join(missing)}")
        warn("Install instructions:")
        install_map = {
            "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
            "gau":       "go install github.com/lc/gau/v2/cmd/gau@latest",
            "dnsx":      "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
            "puredns":   "go install github.com/d3mondev/puredns/v2@latest",
            "httpx":     "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        }
        for t in missing:
            if t in install_map:
                print(f"  {C.CYAN}{t}{C.RESET}: {install_map[t]}")
        return False
    return True

# ─────────────────────────────────────────────
# Output directory setup
# ─────────────────────────────────────────────
def setup_output_dir(domain: str) -> Path:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(f"recon_{domain}_{timestamp}")
    out_dir.mkdir(parents=True, exist_ok=True)
    success(f"Output directory: {out_dir}/")
    return out_dir

# ─────────────────────────────────────────────
# Helper: run shell commands
# ─────────────────────────────────────────────
def run(cmd: str, output_file: Path = None, silent: bool = False) -> list[str]:
    """Run a shell command, optionally write output to file, return lines."""
    if not silent:
        info(f"Running: {C.CYAN}{cmd}{C.RESET}")
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=300
        )
        lines = [l for l in result.stdout.strip().splitlines() if l]
        if output_file and lines:
            output_file.write_text("\n".join(lines) + "\n")
        return lines
    except subprocess.TimeoutExpired:
        warn(f"Command timed out: {cmd}")
        return []
    except Exception as e:
        error(f"Command failed: {e}")
        return []

def count_lines(filepath: Path) -> int:
    if filepath.exists():
        return sum(1 for _ in filepath.read_text().splitlines() if _)
    return 0

def merge_unique(*files: Path, output: Path):
    """Merge multiple files into one, deduplicating lines."""
    seen = set()
    lines = []
    for f in files:
        if f.exists():
            for line in f.read_text().splitlines():
                line = line.strip()
                if line and line not in seen:
                    seen.add(line)
                    lines.append(line)
    output.write_text("\n".join(sorted(lines)) + "\n")
    return len(lines)

# ─────────────────────────────────────────────
# PHASE 1: PASSIVE RECON
# ─────────────────────────────────────────────
def phase_passive(domain: str, out: Path, args) -> Path:
    section("PHASE 1 — PASSIVE RECON")

    # 1a. subfinder
    subfinder_out = out / "subs_subfinder.txt"
    run(
        f"subfinder -d {domain} -all -silent",
        output_file=subfinder_out
    )
    success(f"subfinder: {count_lines(subfinder_out)} subdomains")

    # 1b. crt.sh (no external tool needed — pure Python)
    ct_out = out / "subs_crtsh.txt"
    info(f"Querying crt.sh for *.{domain} ...")
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "recon-script/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
        names = set()
        for entry in data:
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lstrip("*.").lower()
                if name and domain in name:
                    names.add(name)
        ct_out.write_text("\n".join(sorted(names)) + "\n")
        success(f"crt.sh: {len(names)} subdomains")
    except Exception as e:
        warn(f"crt.sh query failed: {e}")

    # 1c. gau — archived URLs
    gau_out = out / "urls_gau.txt"
    blacklist = "png,jpg,gif,ico,svg,woff,woff2,ttf,eot,css,mp4,mp3,zip"
    run(
        f"echo '{domain}' | gau --blacklist {blacklist} --threads {args.threads}",
        output_file=gau_out
    )
    success(f"gau: {count_lines(gau_out)} archived URLs")

    # 1d. Extract juicy patterns from archived URLs
    if gau_out.exists():
        juicy_patterns = (
            r"(api|admin|internal|debug|config|backup|upload|export|import|"
            r"token|key|secret|password|oauth|auth|login|reset|register|swagger|graphql)"
        )
        juicy_out = out / "urls_juicy.txt"
        run(
            f"grep -Ei '{juicy_patterns}' {gau_out} | sort -u",
            output_file=juicy_out
        )
        success(f"Juicy URLs: {count_lines(juicy_out)}")

        param_out = out / "urls_parameterized.txt"
        run(
            f"grep '?' {gau_out} | grep '=' | sort -u",
            output_file=param_out
        )
        success(f"Parameterized URLs: {count_lines(param_out)}")

    # 1e. Merge all subdomains
    all_subs = out / "subs_all_passive.txt"
    total = merge_unique(subfinder_out, ct_out, output=all_subs)
    success(f"Total unique passive subdomains: {C.BOLD}{total}{C.RESET}")

    return all_subs

# ─────────────────────────────────────────────
# PHASE 2: ACTIVE DNS RESOLUTION
# ─────────────────────────────────────────────
def phase_dns(domain: str, passive_subs: Path, out: Path, args) -> Path:
    section("PHASE 2 — ACTIVE DNS RESOLUTION")

    if not passive_subs.exists() or count_lines(passive_subs) == 0:
        warn("No passive subdomains found. Skipping DNS phase.")
        return passive_subs

    # 2a. dnsx — resolve passive subs
    dnsx_out  = out / "subs_resolved_dnsx.txt"
    dnsx_json = out / "subs_resolved_dnsx.json"
    run(
        f"cat {passive_subs} | dnsx -silent -a -resp -json -o {dnsx_json}",
    )

    # Also get plain hostnames
    run(
        f"cat {passive_subs} | dnsx -silent -a -resp-only",
        output_file=dnsx_out
    )
    success(f"dnsx resolved: {count_lines(dnsx_out)} hosts")

    # 2b. puredns — brute-force with wordlist (optional, check for wordlist)
    brute_out = out / "subs_puredns_brute.txt"
    wordlists = [
        "/opt/wordlists/dns/best-dns-wordlist.txt",
        "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
        "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    ]
    wordlist = next((w for w in wordlists if Path(w).exists()), None)

    if wordlist and args.brute:
        resolvers = args.resolvers if args.resolvers else ""
        resolver_flag = f"--resolvers {resolvers}" if resolvers else ""
        run(
            f"puredns bruteforce {wordlist} {domain} "
            f"--rate-limit {args.rate_limit} {resolver_flag} -w {brute_out}"
        )
        success(f"puredns brute: {count_lines(brute_out)} new subdomains")
    elif args.brute:
        warn("Wordlist not found. Skipping puredns brute force.")
        warn("Set wordlist path manually or install SecLists.")

    # 2c. Merge resolved + brute results
    all_resolved = out / "subs_all_resolved.txt"
    total = merge_unique(dnsx_out, brute_out, output=all_resolved)
    success(f"Total unique resolved hosts: {C.BOLD}{total}{C.RESET}")

    # 2d. Extract IPs for further analysis
    ip_out = out / "ips_discovered.txt"
    if dnsx_json.exists():
        run(
            f"cat {dnsx_json} | python3 -c \""
            "import sys,json; "
            "[print(r['a'][0]) for line in sys.stdin "
            "for r in [json.loads(line)] if 'a' in r]\" | sort -u",
            output_file=ip_out
        )
        success(f"Unique IPs: {count_lines(ip_out)}")

    return all_resolved

# ─────────────────────────────────────────────
# PHASE 3: LIVE HOST DETECTION
# ─────────────────────────────────────────────
def phase_live(domain: str, resolved_subs: Path, out: Path, args) -> Path:
    section("PHASE 3 — LIVE HOST DETECTION")

    if not resolved_subs.exists() or count_lines(resolved_subs) == 0:
        warn("No resolved subdomains to probe. Skipping live host phase.")
        return resolved_subs

    # 3a. httpx — full probe with tech detection
    live_json = out / "live_hosts.json"
    live_txt  = out / "live_hosts.txt"

    run(
        f"cat {resolved_subs} | httpx "
        f"-silent -status-code -title -tech-detect -web-server "
        f"-content-length -follow-redirects "
        f"-threads {args.threads} -rate-limit {args.rate_limit} "
        f"-json -o {live_json}"
    )

    # 3b. Also produce a human-readable flat list
    if live_json.exists():
        run(
            f"cat {live_json} | python3 -c \""
            "import sys,json; "
            "[print(f\\\"{r.get('url','')} [{r.get('status_code','')}] "
            "[{r.get('webserver','')}] [{r.get('title','')}] "
            "[{','.join(r.get('tech',[]))}]\\\") "
            "for line in sys.stdin for r in [json.loads(line)]]\"",
            output_file=live_txt
        )

    total_live = count_lines(live_txt)
    success(f"Live hosts: {C.BOLD}{total_live}{C.RESET}")

    # 3c. Filter interesting status codes
    for code in ["200", "403", "401", "301", "302"]:
        code_out = out / f"live_{code}.txt"
        if live_json.exists():
            run(
                f"cat {live_json} | python3 -c \""
                f"import sys,json; "
                f"[print(r.get('url','')) for line in sys.stdin "
                f"for r in [json.loads(line)] if str(r.get('status_code',''))=='{code}']\"",
                output_file=code_out,
                silent=True
            )
            n = count_lines(code_out)
            if n:
                info(f"  HTTP {code}: {n} hosts → {code_out.name}")

    # 3d. Flag admin/juicy titles
    admin_out = out / "live_admin_panels.txt"
    if live_json.exists():
        run(
            f"cat {live_json} | python3 -c \""
            "import sys,json,re; pattern=re.compile("
            r"r'admin|dashboard|manage|portal|internal|staging|login|console',"
            "re.I); "
            "[print(r.get('url','')) for line in sys.stdin "
            "for r in [json.loads(line)] if pattern.search(r.get('title',''))]\"",
            output_file=admin_out,
            silent=True
        )
        n = count_lines(admin_out)
        if n:
            warn(f"  Admin/interesting panels found: {n} → {admin_out.name}")

    return live_txt

# ─────────────────────────────────────────────
# Summary report
# ─────────────────────────────────────────────
def write_summary(domain: str, out: Path, phases: list[str], start_time: float):
    elapsed = time.time() - start_time
    report = out / "recon_summary.md"

    def _count(fname): return count_lines(out / fname)

    lines = [
        f"# Recon Summary: {domain}",
        f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Duration: {elapsed:.0f}s",
        f"Phases run: {', '.join(phases)}",
        "",
        "## Asset Overview",
    ]

    if "passive" in phases:
        lines += [
            f"- Passive subdomains (subfinder): {_count('subs_subfinder.txt')}",
            f"- Passive subdomains (crt.sh):    {_count('subs_crtsh.txt')}",
            f"- Total unique passive subs:       {_count('subs_all_passive.txt')}",
            f"- Archived URLs (gau):             {_count('urls_gau.txt')}",
            f"- Juicy URLs:                      {_count('urls_juicy.txt')}",
            f"- Parameterized URLs:              {_count('urls_parameterized.txt')}",
        ]
    if "dns" in phases:
        lines += [
            f"- Resolved hosts (dnsx):           {_count('subs_resolved_dnsx.txt')}",
            f"- Brute-forced hosts (puredns):    {_count('subs_puredns_brute.txt')}",
            f"- Total resolved:                  {_count('subs_all_resolved.txt')}",
            f"- Unique IPs:                      {_count('ips_discovered.txt')}",
        ]
    if "live" in phases:
        lines += [
            f"- Live hosts:                      {_count('live_hosts.txt')}",
            f"- HTTP 200:                        {_count('live_200.txt')}",
            f"- HTTP 403 (potential bypass):     {_count('live_403.txt')}",
            f"- Admin panels detected:           {_count('live_admin_panels.txt')}",
        ]

    lines += [
        "",
        "## Output Files",
        f"- All output in: `{out}/`",
        "",
        "## Next Steps",
        "1. Review `live_403.txt` — test auth bypass (path variation, method, headers)",
        "2. Review `live_admin_panels.txt` — test unauthenticated access",
        "3. Run kiterunner or ffuf on `live_200.txt` hosts for endpoint discovery",
        "4. Fuzz parameters in `urls_parameterized.txt` for injection/IDOR",
        "5. Analyze `urls_juicy.txt` for exposed API docs or debug endpoints",
    ]

    report.write_text("\n".join(lines) + "\n")
    success(f"Summary report: {report}")

# ─────────────────────────────────────────────
# Target resolution
# ─────────────────────────────────────────────
def resolve_targets(args) -> list[str]:
    """Auto-detect: single domain or file."""
    if args.domain:
        target = args.domain.strip().lstrip("https://").lstrip("http://").rstrip("/")
        return [target]
    if args.file:
        path = Path(args.file)
        if not path.exists():
            error(f"File not found: {args.file}")
            sys.exit(1)
        domains = [
            l.strip().lstrip("https://").lstrip("http://").rstrip("/")
            for l in path.read_text().splitlines()
            if l.strip() and not l.startswith("#")
        ]
        if not domains:
            error("No domains found in file.")
            sys.exit(1)
        return domains
    error("Provide -d <domain> or -f <file>")
    sys.exit(1)

# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog="recon.py",
        description="Bug Bounty Recon CLI — Passive → DNS → Live",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 recon.py -d example.com
  python3 recon.py -f targets.txt
  python3 recon.py -d example.com --phases passive dns
  python3 recon.py -d example.com --brute --resolvers /opt/resolvers.txt
  python3 recon.py -d example.com --rate-limit 50 --threads 20
        """
    )

    # Target input (auto-detect)
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("-d", "--domain", metavar="DOMAIN",
        help="Single target domain (e.g. example.com)")
    target_group.add_argument("-f", "--file", metavar="FILE",
        help="File with one domain per line")

    # Phase control
    parser.add_argument("--phases", nargs="+",
        choices=["passive", "dns", "live"],
        default=["passive", "dns", "live"],
        help="Phases to run (default: all three)")

    # Rate & thread control
    parser.add_argument("--rate-limit", type=int, default=150,
        metavar="N", help="Max requests/sec for active tools (default: 150)")
    parser.add_argument("--threads", type=int, default=50,
        metavar="N", help="Thread count for httpx/gau (default: 50)")

    # DNS options
    parser.add_argument("--brute", action="store_true",
        help="Enable puredns brute-force subdomain enumeration")
    parser.add_argument("--resolvers", metavar="FILE",
        help="Path to custom DNS resolvers list for puredns")

    # Output
    parser.add_argument("--output-dir", metavar="DIR",
        help="Custom output directory (default: auto-named)")

    args = parser.parse_args()

    banner()
    start_time = time.time()

    # Resolve targets
    domains = resolve_targets(args)
    info(f"Targets: {', '.join(domains)}")
    info(f"Phases:  {', '.join(args.phases)}")
    info(f"Rate:    {args.rate_limit} req/s  |  Threads: {args.threads}")

    # Check required tools
    if not check_tools(args.phases):
        warn("Proceeding anyway — missing tools will be skipped.")

    # Run per-domain
    for domain in domains:
        info(f"\nStarting recon on: {C.BOLD}{domain}{C.RESET}")

        out = Path(args.output_dir) if args.output_dir else None
        out = out or setup_output_dir(domain)

        passive_subs  = out / "subs_all_passive.txt"
        resolved_subs = out / "subs_all_resolved.txt"

        if "passive" in args.phases:
            passive_subs = phase_passive(domain, out, args)

        if "dns" in args.phases:
            resolved_subs = phase_dns(domain, passive_subs, out, args)

        if "live" in args.phases:
            phase_live(domain, resolved_subs, out, args)

        write_summary(domain, out, args.phases, start_time)

    elapsed = time.time() - start_time
    print(f"\n{C.GREEN}{C.BOLD}✓ Recon complete in {elapsed:.0f}s{C.RESET}\n")

if __name__ == "__main__":
    main()
