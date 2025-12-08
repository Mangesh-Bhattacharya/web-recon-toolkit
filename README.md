# Web Recon & Reporting Toolkit

A Python-based automated web reconnaissance toolkit that orchestrates popular security scanning tools (Nmap, ffuf, Nuclei) and generates clean CSV/JSON reports with severity tagging.

## Features

- **Multi-Tool Orchestration**: Integrates Nmap, ffuf, and Nuclei
- **HTTP Availability Checks**: Simple HTTP/HTTPS connectivity testing
- **Automated Parsing**: Extracts and normalizes output from all tools
- **Severity Assessment**: Automatic severity tagging (CRITICAL, HIGH, MEDIUM, LOW, INFO)
- **Dual Report Format**: Generates both CSV and JSON reports
- **Flexible Scanning**: Skip specific tools or run HTTP-only checks
- **Comprehensive Logging**: Detailed scan progress and results

## Prerequisites

### Required Tools

Install the following security tools:

```bash
# Nmap (Port Scanner)
sudo apt install nmap  # Debian/Ubuntu
brew install nmap      # macOS

# ffuf (Web Fuzzer)
go install github.com/ffuf/ffuf@latest

# Nuclei (Vulnerability Scanner)
go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest
```

### Python Dependencies

```bash
pip install -r requirements.txt
```

## Installation

```bash
git clone https://github.com/Mangesh-Bhattacharya/web-recon-toolkit.git
cd web-recon-toolkit
pip install -r requirements.txt
chmod +x recon_toolkit.py
```

## Usage

### Basic Scan

```bash
python3 recon_toolkit.py example.com
```

### Advanced Options

```bash
# Full scan with custom ports and wordlist
python3 recon_toolkit.py example.com -p 1-65535 -w /path/to/wordlist.txt

# Scan with Nuclei templates
python3 recon_toolkit.py example.com -t /path/to/nuclei-templates

# HTTP check only (no tools required)
python3 recon_toolkit.py example.com --http-only

# Skip specific tools
python3 recon_toolkit.py example.com --skip-nmap --skip-ffuf

# Custom output directory
python3 recon_toolkit.py example.com -o /path/to/reports
```

### Command-Line Arguments

```
positional arguments:
  target                Target domain or IP address

optional arguments:
  -h, --help            Show help message
  -p, --ports PORTS     Port range for Nmap (default: 1-1000)
  -w, --wordlist PATH   Wordlist for ffuf directory fuzzing
  -t, --templates PATH  Nuclei templates path
  -o, --output DIR      Output directory (default: reports)
  --skip-nmap           Skip Nmap scan
  --skip-ffuf           Skip ffuf scan
  --skip-nuclei         Skip Nuclei scan
  --http-only           Only run HTTP check
```

## Output

The toolkit generates timestamped reports in the specified output directory:

### JSON Report (`report_YYYYMMDD_HHMMSS.json`)

```json
{
  "target": "example.com",
  "scan_time": "2025-12-07T19:48:00",
  "findings": [
    {
      "tool": "nmap",
      "type": "open_port",
      "severity": "MEDIUM",
      "port": "80",
      "protocol": "tcp",
      "service": "http",
      "version": "nginx 1.18.0",
      "description": "Open port 80/tcp running http nginx 1.18.0"
    }
  ]
}
```

### CSV Report (`report_YYYYMMDD_HHMMSS.csv`)

| tool | type | severity | port | service | description |
|------|------|----------|------|---------|-------------|
| nmap | open_port | MEDIUM | 80 | http | Open port 80/tcp running http nginx 1.18.0 |

### Raw Tool Outputs

- `nmap_YYYYMMDD_HHMMSS.xml` - Nmap XML output
- `ffuf_YYYYMMDD_HHMMSS.json` - ffuf JSON output
- `nuclei_YYYYMMDD_HHMMSS.json` - Nuclei JSON output

## Severity Levels

The toolkit automatically assigns severity levels:

- **CRITICAL**: Critical vulnerabilities (from Nuclei)
- **HIGH**: High-risk ports (21, 23, 445, 3389, 5900), sensitive services, 401/403 responses
- **MEDIUM**: Standard services, 200/204 responses
- **LOW**: High-numbered ports, redirects
- **INFO**: Informational findings

## Example Workflow

```bash
# 1. Quick HTTP check
python3 recon_toolkit.py target.com --http-only

# 2. Port scan only
python3 recon_toolkit.py target.com --skip-ffuf --skip-nuclei

# 3. Full reconnaissance
python3 recon_toolkit.py target.com \
  -p 1-10000 \
  -w /usr/share/wordlists/dirb/common.txt \
  -t ~/nuclei-templates

# 4. Review reports
cat reports/report_*.json
```

## Security Considerations

- **Authorization Required**: Only scan systems you own or have permission to test
- **Rate Limiting**: Tools may trigger IDS/IPS systems
- **Legal Compliance**: Ensure compliance with local laws and regulations
- **Responsible Disclosure**: Report vulnerabilities responsibly

## Troubleshooting

### Tool Not Found

If you get "tool not found" errors:

```bash
# Check if tools are in PATH
which nmap ffuf nuclei

# Add Go bin to PATH if needed
export PATH=$PATH:$(go env GOPATH)/bin
```

### Permission Denied

Some Nmap scans require root:

```bash
sudo python3 recon_toolkit.py target.com
```

### Timeout Issues

Increase timeout values in the script or reduce scan scope:

```bash
python3 recon_toolkit.py target.com -p 1-100
```

## Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Submit a pull request

## License

MIT License - See LICENSE file for details

## Disclaimer

This tool is for educational and authorized security testing only. Unauthorized scanning is illegal. Use responsibly.

## Author

Mangesh Bhattacharya

## Acknowledgments

- [Nmap](https://nmap.org/) - Network scanner
- [ffuf](https://github.com/ffuf/ffuf) - Web fuzzer
- [Nuclei](https://github.com/projectdiscovery/nuclei) - Vulnerability scanner
