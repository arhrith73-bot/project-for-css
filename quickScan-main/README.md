# ⚡ QuickScan

Simple, fast web reconnaissance & vulnerability scanner. **Single file. No fuss.**

## Install

```bash
pip install -r requirements.txt
```

## Usage

```bash
python quickscan.py -t <target> [options]
```

| Flag | Description |
|------|-------------|
| `-t` | Target domain, URL, or IP (required) |
| `--html` | Generate HTML report |
| `--out` | Output directory (default: `./reports`) |
| `--threads` | Thread count (default: 15) |
| `--skip-vuln` | Skip vulnerability scanning |
| `--skip-crawl` | Skip web crawling |

## Examples

```bash
# Basic scan
python quickscan.py -t example.com

# With HTML report
python quickscan.py -t example.com --html

# IP target, skip crawl
python quickscan.py -t 192.168.1.1 --skip-crawl

# More threads for speed
python quickscan.py -t example.com --threads 25 --html
```

## What It Does

| Phase | Checks |
|-------|--------|
| **Recon** | DNS (A/MX/NS/TXT), Subdomains (wordlist), HTTP headers, Tech fingerprinting, Port scan |
| **Crawl** | BFS crawl (depth 2), JS files, Parameters, Forms, Interesting paths |
| **Vuln** | Security headers, HTTPS, CORS, Info disclosure, HTTP methods, SQLi, XSS, Open redirect, Nikto, Nuclei |

## Output

- `reports/quickscan_<host>_<timestamp>.json`
- `reports/quickscan_<host>_<timestamp>.html` (with `--html`)

## Notes

- **Nikto** and **Nuclei** are used automatically if installed; skipped otherwise.
- Only scan targets you are authorized to test.
