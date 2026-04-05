# Master OSINT Tool

Automated comprehensive OSINT (Open Source Intelligence) gathering tool for security professionals.

## Features

- **Domain Enumeration** - WHOIS, DNS records, SSL info, IP resolution
- **Subdomain Discovery** - Brute-force + passive enumeration
- **Port Scanning** - Common ports + deep scan (1000 ports)
- **Technology Detection** - Server, framework, hosting detection
- **Directory Brute-force** - Find hidden directories
- **CMS Detection** - WordPress, Joomla, Drupal, etc.
- **Vulnerability Scanning** - Basic vulnerability checks
- **Phone Number OSINT** - Phone number validation and info
- **Email OSINT** - Breach database checks
- **IP Geolocation** - Geographic IP information

## Requirements

```bash
pip install requests dnspython whois phonenumbers colorama
```

Optional (for full functionality):
```bash
pip install whatweb theHarvester
```

## Usage

```bash
# Full scan
python3 master_osint.py <target> --scan full

# Specific scans
python3 master_osint.py example.com --scan domain
python3 master_osint.py example.com --scan subdomain
python3 master_osint.py example.com --scan port
python3 master_osint.py example.com --scan tech
python3 master_osint.py example.com --scan dir
python3 master_osint.py example.com --scan cms

# Scan different target types
python3 master_osint.py 8.8.8.8 --scan ip
python3 master_osint.py "+1234567890" --scan phone
python3 master_osint.py "email@example.com" --scan email
```

## Target Types

The tool automatically detects:
- **Domain** (e.g., example.com)
- **IP Address** (e.g., 8.8.8.8)
- **Phone Number** (e.g., +1234567890)
- **Email** (e.g., email@example.com)

## Output

Results are saved to `osint_results/` directory as JSON files.

## Legal Disclaimer

This tool is for authorized security testing and educational purposes only. 
Always obtain proper permission before scanning any target.

## License

MIT License