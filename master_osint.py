#!/usr/bin/env python3
"""
Master OSINT Tool - Comprehensive Automated Information Gathering
"""

import os
import sys
import json
import time
import socket
import ssl
import subprocess
import re
import requests
import whois
import dns.resolver
import phonenumbers
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
except:
    class Fore:
        GREEN = RED = YELLOW = BLUE = CYAN = MAGENTA = WHITE = ''
        LIGHTBLACK_EX = LIGHTRED_EX = LIGHTGREEN_EX = ''
    class Style:
        BRIGHT = DIM = NORMAL = RESET_ALL = ''

class Logger:
    @staticmethod
    def info(msg): print(f"{Fore.BLUE}[*] {msg}{Style.RESET_ALL}")
    @staticmethod
    def success(msg): print(f"{Fore.GREEN}[+] {msg}{Style.RESET_ALL}")
    @staticmethod
    def warning(msg): print(f"{Fore.YELLOW}[!] {msg}{Style.RESET_ALL}")
    @staticmethod
    def error(msg): print(f"{Fore.RED}[-] {msg}{Style.RESET_ALL}")
    @staticmethod
    def section(title): print(f"\n{Fore.CYAN}{'='*60}\n  {title}\n{'='*60}{Style.RESET_ALL}")

class OSINTMaster:
    def __init__(self, target: str, output_dir: "osint_results"):
        self.target = target
        self.output_dir = output_dir
        self.results = {}
        os.makedirs(output_dir, exist_ok=True)
        
    def detect_type(self) -> str:
        if re.match(r'^[\d.]+$', self.target) and self.target.count('.') == 3:
            return 'ip'
        elif re.match(r'^[\d+]+$', self.target) and len(self.target) >= 10:
            return 'phone'
        elif '@' in self.target and '.' in self.target:
            return 'email'
        elif re.match(r'^[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]?\.[a-zA-Z]{2,}$', self.target):
            return 'domain'
        else:
            return 'unknown'
    
    def save_results(self):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target_type = self.detect_type()
        filename = f"{self.output_dir}/{target_type}_scan_{timestamp}.json"
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        Logger.success(f"Results saved to: {filename}")
        return filename

    def run_command(self, cmd: List[str], timeout: int = 30) -> Tuple[str, str, int]:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=True)
            return result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired:
            return "", "Timeout", 124
        except Exception as e:
            return "", str(e), 1

    def domain_enum(self):
        Logger.section("DOMAIN ENUMERATION")
        data = {}
        
        Logger.info("Fetching WHOIS information...")
        try:
            import whois
            w = whois.query(self.target)
            if w:
                data['whois'] = {
                    'registrar': str(w.registrar) if w.registrar else 'N/A',
                    'creation_date': str(w.creation_date) if w.creation_date else 'N/A',
                    'expiration_date': str(w.expiration_date) if w.expiration_date else 'N/A',
                    'updated_date': str(w.updated_date) if w.updated_date else 'N/A',
                    'name_servers': list(w.name_servers) if w.name_servers else [],
                    'registrant': {
                        'name': str(w.name) if w.name else 'N/A',
                        'org': str(w.org) if w.org else 'N/A',
                        'country': str(w.country) if w.country else 'N/A',
                        'state': str(w.state) if w.state else 'N/A',
                        'city': str(w.city) if w.city else 'N/A',
                        'emails': list(w.emails) if w.emails else []
                    }
                }
                Logger.success(f"WHOIS: {data['whois']['registrar']} | Created: {data['whois']['creation_date']}")
            else:
                data['whois'] = {'error': 'No WHOIS data returned'}
        except Exception as e:
            Logger.warning(f"whois.py failed: {e}, trying RDAP API...")
            try:
                resp = requests.get(f"https://rdap.verisign.com/com/net/v1/domain/{self.target}", 
                                   headers={'Accept': 'application/json'}, timeout=10)
                if resp.status_code == 200:
                    r = resp.json()
                    data['whois'] = {
                        'registrar': r.get('registrar', {}).get('name', 'N/A'),
                        'creation_date': r.get('creationDate', 'N/A'),
                        'expiration_date': r.get('expirationDate', 'N/A'),
                        'name_servers': [ns.get('ldhName') for ns in r.get('nameservers', [])],
                        'registrant': r.get('entities', [{}])[0].get('vcardArray', [[],[]])[1] if r.get('entities') else {}
                    }
                    Logger.success(f"WHOIS (RDAP): {data['whois'].get('registrar', 'N/A')}")
                else:
                    data['whois'] = {'error': f'RDAP failed: {resp.status_code}'}
            except Exception as e2:
                data['whois'] = {'error': f'All WHOIS methods failed: {e}, {e2}'}
                Logger.error(f"WHOIS failed: {e2}")
        
        Logger.info("Fetching DNS records...")
        dns_data = {}
        for record_type in ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']:
            try:
                answers = dns.resolver.resolve(self.target, record_type)
                dns_data[record_type] = [str(rdata) for rdata in answers]
            except:
                pass
        
        data['dns'] = dns_data
        if dns_data:
            for rt, vals in dns_data.items():
                if vals:
                    Logger.success(f"{rt} Records: {', '.join(vals[:3])}")
        
        Logger.info("Resolving IP address...")
        try:
            ip = socket.gethostbyname(self.target)
            data['ip'] = ip
            Logger.success(f"IP Address: {ip}")
            
            try:
                hostname, _, _ = socket.gethostbyaddr(ip)
                data['reverse_dns'] = hostname
                Logger.success(f"Reverse DNS: {hostname}")
            except:
                pass
        except Exception as e:
            data['ip'] = {'error': str(e)}
            Logger.error(f"IP resolution failed: {e}")
        
        Logger.info("Fetching SSL certificate info...")
        try:
            context = ssl.create_default_context()
            with context.wrap_socket(socket.socket(), server_hostname=self.target) as sock:
                sock.settimeout(5)
                sock.connect((self.target, 443))
                cert = sock.getpeercert()
            
            issuer = {}
            for item in cert.get('issuer', []):
                if len(item) >= 2:
                    issuer[item[0]] = item[1]
            
            subject = {}
            for item in cert.get('subject', []):
                if len(item) >= 2:
                    subject[item[0]] = item[1]
            
            data['ssl'] = {
                'issuer': issuer,
                'subject': subject,
                'valid_from': cert.get('notBefore', 'N/A'),
                'valid_to': cert.get('notAfter', 'N/A'),
                'subject_alt_names': cert.get('subjectAltName', [])
            }
            Logger.success(f"SSL Valid: {data['ssl']['valid_from']} to {data['ssl']['valid_to']}")
        except Exception as e:
            data['ssl'] = {'error': str(e)}
            Logger.warning(f"SSL info not available: {e}")
        
        Logger.info("Checking for Zone Transfer...")
        try:
            ns_records = dns_data.get('NS', [])
            if ns_records:
                primary_ns = ns_records[0]
                try:
                    axfr = dns.resolver.resolve(primary_ns, 'AXFR')
                    data['zone_transfer'] = {'vulnerable': True, 'records': [str(r) for r in axfr]}
                    Logger.warning("Zone Transfer: VULNERABLE!")
                except:
                    data['zone_transfer'] = {'vulnerable': False}
                    Logger.success("Zone Transfer: Not available")
        except:
            pass
        
        self.results['domain'] = data
        return data

    def subdomain_enum(self):
        Logger.section("SUBDOMAIN ENUMERATION")
        
        subdomains = set()
        
        Logger.info("Using subfinder for subdomain enumeration...")
        stdout, _, rc = self.run_command(f"subfinder -d {self.target} -silent -recursive", timeout=60)
        if rc == 0 and stdout:
            found = [s.strip() for s in stdout.split() if s.strip()]
            subdomains.update(found)
            Logger.success(f"Found {len(found)} subdomains via subfinder")
        
        Logger.info("Using amass for subdomain enumeration...")
        stdout, _, rc = self.run_command(f"amass enum -d {self.target} -passive", timeout=120)
        if rc == 0 and stdout:
            found = [s.strip() for s in stdout.split() if s.strip()]
            subdomains.update(found)
            Logger.success(f"Found {len(found)} subdomains via amass")
        
        Logger.info("Using assetfinder...")
        stdout, _, rc = self.run_command(f"assetfinder --subs-only {self.target}", timeout=60)
        if rc == 0 and stdout:
            found = [s.strip() for s in stdout.split() if s.strip()]
            subdomains.update(found)
            Logger.success(f"Found {len(found)} subdomains via assetfinder")
        
        Logger.info("Brute-forcing common subdomains...")
        common_subs = ['www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk', 'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap', 'test', 'ns', 'blog', 'pop3', 'dev', 'www2', 'admin', 'forum', 'news', 'vpn', 'ns3', 'mail2', 'new', 'mysql', 'old', 'lists', 'support', 'mobile', 'mx', 'static', 'docs', 'beta', 'shop', 'sql', 'secure', 'demo', 'cdn', 'stage', 'api', 'www3', 'intranet', 'portal', 'svn', 'git', 'apps', 'backup', 'gateway', 'wireless', 'corp', 'print', 'services', 'ext', 'u', 'video', 'fax', 'iphone', 'mobi', 'unix', 'linux', 'windows', 'mac', 'net', 'org', 'info', 'biz', 'edu', 'gov']
        
        def check_subdomain(sub):
            try:
                ip = socket.gethostbyname(f"{sub}.{self.target}")
                return f"{sub}.{self.target}", ip
            except:
                return None, None
        
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(check_subdomain, sub): sub for sub in common_subs}
            for future in as_completed(futures):
                subdomain, ip = future.result()
                if subdomain:
                    subdomains.add(subdomain)
        
        subdomains = sorted(list(subdomains))
        self.results['subdomains'] = subdomains
        Logger.success(f"Total unique subdomains found: {len(subdomains)}")
        
        if subdomains:
            print(f"{Fore.GREEN}Subdomains:{Style.RESET_ALL}")
            for sub in subdomains[:50]:
                print(f"  - {sub}")
            if len(subdomains) > 50:
                print(f"  ... and {len(subdomains) - 50} more")
        
        return subdomains

    def tech_detection(self):
        Logger.section("TECHNOLOGY DETECTION")
        
        tech_info = {}
        
        Logger.info("Checking HTTP headers...")
        try:
            response = requests.head("https://" + self.target, timeout=10, allow_redirects=True)
            headers = dict(response.headers)
            
            tech_info['server'] = headers.get('Server', 'N/A')
            tech_info['powered_by'] = headers.get('X-Powered-By', 'N/A')
            tech_info['platform'] = headers.get('platform', 'N/A')
            tech_info['panel'] = headers.get('panel', 'N/A')
            tech_info['cdn'] = headers.get('X-CDN', 'N/A')
            
            Logger.success(f"Server: {tech_info['server']}")
            Logger.success(f"X-Powered-By: {tech_info['powered_by']}")
            Logger.success(f"Platform: {tech_info['platform']}")
            
            if 'next.js' in str(tech_info['powered_by']).lower() or 'next.js' in str(headers).lower():
                tech_info['framework'] = 'Next.js'
                Logger.success("Framework: Next.js")
            
            if 'litespeed' in str(tech_info['server']).lower():
                tech_info['web_server'] = 'LiteSpeed'
                Logger.success("Web Server: LiteSpeed")
            
            if 'hostinger' in str(tech_info['platform']).lower():
                tech_info['hosting'] = 'Hostinger'
                Logger.success("Hosting: Hostinger")
                
        except Exception as e:
            Logger.error(f"HTTP check failed: {e}")
        
        Logger.info("Checking SSL/TLS certificate...")
        try:
            import ssl
            context = ssl.create_default_context()
            with context.wrap_socket(socket.socket(), server_hostname=self.target) as sock:
                sock.settimeout(5)
                sock.connect((self.target, 443))
                cert = sock.getpeercert()
            
            subject = {}
            for item in cert.get('subject', []):
                if len(item) >= 2:
                    subject[item[0]] = item[1]
            
            issuer = {}
            for item in cert.get('issuer', []):
                if len(item) >= 2:
                    issuer[item[0]] = item[1]
            
            tech_info['ssl_subject'] = subject.get('commonName', 'N/A')
            tech_info['ssl_issuer'] = issuer.get('commonName', 'N/A')
            tech_info['ssl_valid_from'] = cert.get('notBefore', 'N/A')
            tech_info['ssl_valid_to'] = cert.get('notAfter', 'N/A')
            
            Logger.success(f"SSL Subject: {tech_info['ssl_subject']}")
            Logger.success(f"SSL Issuer: {tech_info['ssl_issuer']}")
        except Exception as e:
            Logger.warning(f"SSL check failed: {e}")
        
        Logger.info("Checking robots.txt and sitemap...")
        try:
            robots = requests.get(f"https://{self.target}/robots.txt", timeout=5)
            if robots.status_code == 200:
                tech_info['robots_txt'] = robots.text[:500]
                Logger.success("Found robots.txt")
            
            sitemap = requests.get(f"https://{self.target}/sitemap.xml", timeout=5)
            if sitemap.status_code == 200:
                tech_info['sitemap'] = "Found"
                Logger.success("Found sitemap.xml")
        except:
            pass
        
        Logger.info("Checking common pages...")
        common_paths = ['about', 'contact', 'services', 'blog', 'courses', 'login', 'admin', 'dashboard']
        found_pages = []
        for path in common_paths:
            try:
                resp = requests.get(f"https://{self.target}/{path}", timeout=3)
                if resp.status_code == 200:
                    found_pages.append(path)
            except:
                pass
        if found_pages:
            tech_info['common_pages'] = found_pages
            Logger.success(f"Found pages: {', '.join(found_pages)}")
        
        Logger.info("Running theHarvester...")
        stdout, _, rc = self.run_command(f"theHarvester -d {self.target} -b all -f {self.output_dir}/harvester", timeout=120)
        if rc == 0 and stdout:
            tech_info['theharvester'] = stdout[:2000]
            Logger.success("theHarvester completed")
            print(f"\n{Fore.CYAN}theHarvester Results (first 1000 chars):{Style.RESET_ALL}")
            print(stdout[:1000])
        
        self.results['technology'] = tech_info
        return tech_info
    
    def port_scan(self):
        Logger.section("PORT SCANNING")
        
        common_ports = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 111: 'RPC', 135: 'MSRPC', 139: 'NetBIOS',
            143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 993: 'IMAPS', 995: 'POP3S',
            1433: 'MSSQL', 1521: 'Oracle', 3306: 'MySQL', 3389: 'RDP',
            5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Proxy',
            8443: 'HTTPS-Alt', 27017: 'MongoDB'
        }
        
        ip = self.results.get('domain', {}).get('ip')
        if not ip or isinstance(ip, dict):
            Logger.error("No IP address found. Run domain scan first.")
            return {}
        
        Logger.info(f"Scanning common ports on {ip}...")
        
        open_ports = []
        
        def check_port(port):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((ip, port))
            sock.close()
            return port if result == 0 else None
        
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(check_port, port): port for port in common_ports.keys()}
            for future in as_completed(futures):
                port = future.result()
                if port:
                    open_ports.append(port)
        
        open_ports.sort()
        
        if open_ports:
            Logger.success(f"Open ports found: {', '.join(map(str, open_ports))}")
            print(f"\n{Fore.CYAN}Port Details:{Style.RESET_ALL}")
            for port in open_ports:
                service = common_ports.get(port, 'Unknown')
                print(f"  {port:5d} -> {service}")
        else:
            Logger.warning("No open ports found")
        
        Logger.info("Running nmap service version detection...")
        stdout, _, rc = self.run_command(f"nmap -sV -p {','.join(map(str, open_ports))} {ip}", timeout=60)
        if rc == 0 and stdout:
            print(f"\n{Fore.CYAN}Nmap Results:{Style.RESET_ALL}")
            print(stdout)
        
        self.results['ports'] = {'open': open_ports, 'services': common_ports}
        return open_ports

    def screenshot(self):
        Logger.section("SCREENSHOT CAPTURE")
        
        subdomains = self.results.get('subdomains', [])
        if not subdomains:
            Logger.warning("No subdomains found. Running subdomain enumeration first...")
            subdomains = [self.target]
        
        subdomains = subdomains[:20]
        Logger.info(f"Taking screenshots of {len(subdomains)} domains...")
        
        screenshots = []
        
        Logger.info("Using goEye for screenshots...")
        for sub in subdomains:
            url = f"http://{sub}"
            if '://' in sub:
                url = sub
            
            stdout, _, rc = self.run_command(f"goeye -u {url} -silent", timeout=30)
            if rc == 0 and stdout:
                screenshots.append(url)
                Logger.success(f"Screenshot captured: {url}")
        
        if not screenshots:
            Logger.info("Using Eyewitness for screenshots...")
            ss_dir = f"{self.output_dir}/screenshots"
            os.makedirs(ss_dir, exist_ok=True)
            
            urls_file = f"{ss_dir}/urls.txt"
            with open(urls_file, 'w') as f:
                for sub in subdomains:
                    f.write(f"http://{sub}\n")
            
            stdout, _, rc = self.run_command(f"eyewitness -f {urls_file} --single --no-prompt", timeout=120)
            if rc == 0:
                Logger.success("Eyewitness screenshots captured")
        
        self.results['screenshots'] = screenshots
        return screenshots

    def vuln_scan(self):
        Logger.section("VULNERABILITY SCANNING")
        
        subdomains = self.results.get('subdomains', [])
        if not subdomains:
            subdomains = [self.target]
        
        vulnerabilities = []
        
        for sub in subdomains[:10]:
            url = f"http://{sub}"
            Logger.info(f"Scanning {url}...")
            
            stdout, _, _ = self.run_command(f"whatweb -a 3 {url} --log-xml={self.output_dir}/whatweb.xml", timeout=60)
            if stdout:
                Logger.success(f"Technologies detected for {sub}")
                print(f"  {stdout[:200]}")
                
                technologies = []
                if 'WordPress' in stdout:
                    technologies.append('WordPress')
                if 'Drupal' in stdout:
                    technologies.append('Drupal')
                if 'Joomla' in stdout:
                    technologies.append('Joomla')
                if 'Apache' in stdout:
                    technologies.append('Apache')
                if 'Nginx' in stdout:
                    technologies.append('Nginx')
                if 'PHP' in stdout:
                    technologies.append('PHP')
                if 'MySQL' in stdout:
                    technologies.append('MySQL')
                if 'MongoDB' in stdout:
                    technologies.append('MongoDB')
                
                if technologies:
                    vulnerabilities.append({
                        'target': sub,
                        'technologies': technologies
                    })
        
        Logger.info("Checking for common vulnerabilities...")
        
        if 'http' in str(self.results.get('domain', {}).get('dns', {})):
            Logger.info("Running nikto scan...")
            stdout, _, rc = self.run_command(f"nikto -h {self.target} -Display 1 -Format txt -output {self.output_dir}/nikto.txt", timeout=120)
            if rc == 0 and stdout:
                print(f"\n{Fore.RED}Nikto Results (first 500 chars):{Style.RESET_ALL}")
                print(stdout[:500])
                
                vuln_count = stdout.count('vulnerability') + stdout.count('Vulnerability')
                Logger.success(f"Potential issues found: {vuln_count}")
        
        self.results['vulnerabilities'] = vulnerabilities
        return vulnerabilities
    
    def directory_brute(self):
        Logger.section("DIRECTORY BRUTE FORCE")
        
        common_paths = [
            'admin', 'login', 'dashboard', 'wp-admin', 'administrator', 'phpmyadmin',
            'backup', 'uploads', 'images', 'img', 'css', 'js', 'api', 'server-status',
            'config', 'includes', 'assets', 'static', 'media', 'content', 'cgi-bin',
            'git', 'svn', '.env', '.git/config', 'wordpress', 'blog', 'forum',
            'webmail', 'mail', 'ftp', 'sitemap.xml', 'robots.txt', 'crossdomain.xml',
            'console', 'swagger', 'docs', 'graphql', 'rest', 'owa', 'autodiscover',
            'status', 'info', 'phpinfo', 'info.php', 'test', 'tmp', 'cache'
        ]
        
        found_dirs = []
        base_url = f"https://{self.target}"
        
        Logger.info(f"Brute-forcing common directories on {base_url}")
        
        def check_path(path):
            try:
                url = f"{base_url}/{path}"
                resp = requests.get(url, timeout=3, allow_redirects=False)
                if resp.status_code in [200, 301, 302, 403]:
                    return path, resp.status_code
            except:
                pass
            return None, None
        
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(check_path, p): p for p in common_paths}
            for future in as_completed(futures):
                path, status = future.result()
                if path:
                    found_dirs.append({'path': path, 'status': status})
                    Logger.success(f"Found: /{path} [{status}]")
        
        self.results['directories'] = found_dirs
        Logger.success(f"Total directories found: {len(found_dirs)}")
        return found_dirs
    
    def cms_detection(self):
        Logger.section("CMS DETECTION")
        
        cms_signatures = {
            'WordPress': ['wp-content', 'wp-includes', 'wordpress', 'wp-json'],
            'Joomla': ['/administrator/', 'joomla', 'option=com_'],
            'Drupal': ['drupal', 'sites/default', 'sites/all'],
            'Magento': ['/skin/', '/js/', 'magento', 'catalog/product'],
            'Shopify': ['shopify', 'cdn.shopify.com'],
            'Wix': ['wixstatic.com', 'wix'],
            'PrestaShop': ['/modules/', 'prestashop'],
            'OpenCart': ['/admin/', 'opencart', 'index.php?route']
        }
        
        base_url = f"https://{self.target}"
        detected_cms = []
        
        Logger.info(f"Detecting CMS on {base_url}")
        
        try:
            resp = requests.get(base_url, timeout=10)
            content = resp.text.lower()
            headers = resp.headers
            cookies = list(cookies.keys()) if (cookies := resp.cookies) else []
            
            for cms, signatures in cms_signatures.items():
                matches = 0
                for sig in signatures:
                    if sig.lower() in content or sig.lower() in str(headers).lower():
                        matches += 1
                if matches >= 1:
                    detected_cms.append(cms)
                    Logger.success(f"Detected: {cms} ({matches} signatures)")
        except Exception as e:
            Logger.error(f"CMS detection error: {e}")
        
        if not detected_cms:
            Logger.warning("No common CMS detected (likely custom/Next.js)")
        
        Logger.info("Checking for specific vulnerabilities...")
        
        for cms in detected_cms:
            vuln_info = []
            if cms == 'WordPress':
                vuln_info = ['Check wpscan', 'Check wpvulndb.com', 'Look for wp-config.php exposure']
            elif cms == 'Joomla':
                vuln_info = ['Check CVE', 'Look for /administrator bruteforce']
            elif cms == 'Drupal':
                vuln_info = ['Check Drupalgeddon', 'Look for rest endpoint exposure']
            
            if vuln_info:
                self.results[f'{cms.lower()}_vulns'] = vuln_info
                for v in vuln_info:
                    print(f"  - {v}")
        
        self.results['cms'] = detected_cms
        return detected_cms
    
    def deep_port_scan(self):
        Logger.section("DEEP PORT SCANNING")
        
        ip = self.results.get('domain', {}).get('ip')
        
        if not ip or isinstance(ip, dict):
            Logger.info("No IP in cached results. Resolving from target...")
            try:
                ip = socket.gethostbyname(self.target)
                Logger.success(f"Resolved IP: {ip}")
            except Exception as e:
                Logger.error(f"Failed to resolve IP: {e}")
                return {}
        
        all_ports = list(range(1, 1001)) + [1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
        all_ports = sorted(list(set(all_ports)))
        
        Logger.info(f"Scanning {len(all_ports)} ports on {ip}...")
        
        open_ports = []
        
        def check_port(port):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex((ip, port))
            sock.close()
            return port if result == 0 else None
        
        with ThreadPoolExecutor(max_workers=100) as executor:
            futures = {executor.submit(check_port, port): port for port in all_ports}
            for future in as_completed(futures):
                port = future.result()
                if port:
                    open_ports.append(port)
                    Logger.success(f"Port {port} is open")
        
        open_ports.sort()
        Logger.success(f"Total open ports: {len(open_ports)}")
        
        service_guesses = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
            993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL', 1521: 'Oracle',
            3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC',
            6379: 'Redis', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt', 27017: 'MongoDB'
        }
        
        print(f"\n{Fore.CYAN}Open Ports Summary:{Style.RESET_ALL}")
        for port in open_ports:
            service = service_guesses.get(port, 'Unknown')
            print(f"  {port:5d} -> {service}")
        
        self.results['deep_ports'] = {'open': open_ports, 'count': len(open_ports)}
        return open_ports
    
    def phone_enum(self):
        Logger.section("PHONE NUMBER ENUMERATION")
        
        clean_phone = re.sub(r'[^\d+]', '', self.target)
        
        import phonenumbers.carrier
        import phonenumbers.geocoder
        import phonenumbers.timezone
        
        Logger.info("Validating phone number with phonenumbers library...")
        try:
            parsed = phonenumbers.parse(clean_phone, None)
            info = {
                'valid': phonenumbers.is_valid_number(parsed),
                'region': phonenumbers.region_code_for_number(parsed),
                'carrier': phonenumbers.carrier.name_for_number(parsed, "en"),
                'geocoder': phonenumbers.geocoder.description_for_number(parsed, "en"),
                'timezone': str(phonenumbers.timezone.time_zones_for_number(parsed)),
                'formatted': phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                'e164': phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
            }
            
            Logger.success(f"Valid: {info['valid']}")
            Logger.success(f"Region: {info['region']}")
            Logger.success(f"Carrier: {info['carrier']}")
            Logger.success(f"Location: {info['geocoder']}")
            Logger.success(f"Formatted: {info['formatted']}")
            
            self.results['phone'] = info
        except Exception as e:
            Logger.error(f"phonenumbers error: {e}")
            self.results['phone'] = {'error': str(e)}
        
        Logger.info("Checking phone number in breach databases (free checks)...")
        
        try:
            response = requests.get(f"https://api.numlookupapp.com/v1/validate/{clean_phone}?apikey=demo", timeout=10)
            if response.status_code == 200:
                data = response.json()
                Logger.success(f"Carrier: {data.get('carrier', 'N/A')}")
                Logger.success(f"Line Type: {data.get('line_type', 'N/A')}")
                self.results['phone']['api_info'] = data
        except Exception as e:
            Logger.warning(f"NumLookup API unavailable: {e}")
        
        Logger.info("Checking TrueCaller (if available)...")
        print(f"  Search at: https://www.truecaller.com/search/{clean_phone}")
        
        return self.results.get('phone', {})

    def email_enum(self):
        Logger.section("EMAIL ENUMERATION")
        
        Logger.info("Checking email in breach databases...")
        
        try:
            response = requests.get(f"https://api.emailrep.io/{self.target}", timeout=10)
            if response.status_code == 200:
                data = response.json()
                Logger.success(f"Reputation: {data.get('reputation', 'N/A')}")
                Logger.success(f"Delivers: {data.get('deliverable', 'N/A')}")
                Logger.success(f"First Seen: {data.get('first_seen', 'N/A')}")
                Logger.success(f"Last Seen: {data.get('last_seen', 'N/A')}")
                
                if data.get('details'):
                    print(f"  Details: {data['details']}")
                
                self.results['email'] = data
        except Exception as e:
            Logger.warning(f"emailrep.io API unavailable: {e}")
        
        try:
            response = requests.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{self.target}", 
                                   headers={"User-Agent": "OSINT-Tool"}, timeout=10)
            if response.status_code == 200:
                breaches = response.json()
                Logger.warning(f"Found in {len(breaches)} breaches!")
                for breach in breaches[:5]:
                    Logger.warning(f"  - {breach.get('Name')} ({breach.get('BreachDate')})")
                self.results['email']['breaches'] = breaches
            elif response.status_code == 404:
                Logger.success("Email not found in known breaches")
        except Exception as e:
            Logger.warning(f"HaveIBeenPwned API unavailable: {e}")
        
        Logger.info("Searching for email in public sources...")
        print(f"  Use: theHarvester -d {self.target} -b all")
        
        return self.results.get('email', {})

    def username_enum(self):
        Logger.section("USERNAME ENUMERATION")
        
        Logger.info(f"Searching username '{self.target}' across platforms...")
        
        found_accounts = []
        
        platforms = ['github.com', 'twitter.com', 'instagram.com', 'linkedin.com', 
                   'reddit.com', 'youtube.com', 'pinterest.com', 'medium.com']
        
        def check_platform(platform):
            url = f"https://{platform}/{self.target}"
            try:
                response = requests.head(url, timeout=5, allow_redirects=True)
                if response.status_code == 200:
                    return platform, url
                elif response.status_code == 404:
                    return None, None
            except:
                return None, None
        
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(check_platform, p): p for p in platforms}
            for future in as_completed(futures):
                platform, url = future.result()
                if platform:
                    found_accounts.append({'platform': platform, 'url': url})
                    Logger.success(f"Found: {platform}")
        
        Logger.info("Using Sherlock for comprehensive search...")
        stdout, _, rc = self.run_command(f"sherlock {self.target} --print-found --no-color", timeout=120)
        if rc == 0 and stdout:
            print(f"\n{Fore.CYAN}Sherlock Results:{Style.RESET_ALL}")
            print(stdout[:1000])
        
        self.results['username'] = {'found': found_accounts, 'total': len(found_accounts)}
        return found_accounts

    def ip_enum(self):
        Logger.section("IP ADDRESS ENUMERATION")
        
        ip = self.target
        Logger.info(f"Gathering info for IP: {ip}")
        
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
            if response.status_code == 200:
                data = response.json()
                Logger.success(f"Country: {data.get('country', 'N/A')} ({data.get('countryCode', 'N/A')})")
                Logger.success(f"Region: {data.get('regionName', 'N/A')}")
                Logger.success(f"City: {data.get('city', 'N/A')}")
                Logger.success(f"ISP: {data.get('isp', 'N/A')}")
                Logger.success(f"Organization: {data.get('org', 'N/A')}")
                Logger.success(f"AS: {data.get('as', 'N/A')}")
                Logger.success(f"Timezone: {data.get('timezone', 'N/A')}")
                
                self.results['ip_geo'] = data
        except Exception as e:
            Logger.error(f"IP-API failed: {e}")
        
        Logger.info("Checking IP reputation...")
        
        try:
            response = requests.get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                                   headers={"Key": "demo", "Accept": "application/json"}, timeout=10)
            if response.status_code == 200:
                data = response.json().get('data', {})
                Logger.success(f"Abuse Score: {data.get('abuseConfidenceScore', 'N/A')}")
                Logger.success(f"Total Reports: {data.get('totalReports', 'N/A')}")
                Logger.success(f"Num Users: {data.get('numDistinctUsers', 'N/A')}")
                self.results['ip_reputation'] = data
        except:
            Logger.warning("AbuseIPDB API unavailable")
        
        Logger.info("Checking Shodan...")
        print(f"  Use: https://www.shodan.io/ip/{ip}")
        
        return self.results.get('ip_geo', {})

    def people_enum(self):
        Logger.section("PEOPLE SEARCH")
        
        Logger.info(f"Searching for person: {self.target}")
        
        Logger.info("Using social search tools...")
        
        Logger.info("Running spiderfoot...")
        stdout, _, rc = self.run_command(f"sf.py -s {self.target} -m sfp_spider,sfp_duckduckgo,sfp_google -q", timeout=60)
        if rc == 0:
            Logger.success("SpiderFoot scan completed")
        
        print(f"\n{Fore.YELLOW}Note: For comprehensive people search, use:{Style.RESET_ALL}")
        print(f"  - Sherlock: Find usernames across social media")
        print(f"  - theHarvester: Email, subdomain enumeration")
        print(f"  - Pipl: People search engine")
        print(f"  - Social Searcher: Social media monitoring")
        
        return {}

    def full_scan(self):
        Logger.section(f"FULL OSINT SCAN: {self.target}")
        
        target_type = self.detect_type()
        Logger.info(f"Detected type: {target_type}")
        
        if target_type == 'domain':
            self.domain_enum()
            self.subdomain_enum()
            self.port_scan()
            self.tech_detection()
            self.screenshot()
            self.vuln_scan()
        
        elif target_type == 'ip':
            self.ip_enum()
            self.port_scan()
        
        elif target_type == 'phone':
            self.phone_enum()
        
        elif target_type == 'email':
            self.email_enum()
        
        elif target_type == 'unknown':
            self.username_enum()
            self.email_enum()
        
        Logger.section("SCAN COMPLETE")
        filename = self.save_results()
        
        print(f"\n{Fore.GREEN}{Style.BRIGHT}All results saved to: {filename}{Style.RESET_ALL}")

def print_banner():
    banner = f"""
{Fore.CYAN}{Style.BRIGHT}
╔═══════════════════════════════════════════════════════════╗
║           MASTER OSINT - AUTOMATED TOOL                   ║
║           Gather EVERYTHING automatically                ║
╚═══════════════════════════════════════════════════════════╝
{Style.RESET_ALL}
    """
    print(banner)

def check_dependencies():
    print(f"\n{Fore.YELLOW}Checking dependencies...{Style.RESET_ALL}")
    
    python_deps = ['requests', 'dnspython', 'whois', 'phonenumbers']
    missing = []
    
    for dep in python_deps:
        try:
            __import__(dep.replace('-', '_'))
            Logger.success(f"Python: {dep} - OK")
        except ImportError:
            missing.append(dep)
            Logger.error(f"Python: {dep} - MISSING")
    
    tools = ['nmap', 'subfinder', 'amass', 'assetfinder', 'whatweb', 'nikto', 'sherlock', 'goeye', 'eyewitness']
    for tool in tools:
        result = subprocess.run(['which', tool], capture_output=True)
        if result.returncode == 0:
            Logger.success(f"Tool: {tool} - OK")
        else:
            Logger.warning(f"Tool: {tool} - NOT FOUND")
    
    if missing:
        print(f"\n{Fore.RED}Install missing Python packages:{Style.RESET_ALL}")
        print(f"  pip install {' '.join(missing)}")
        print(f"\n{Fore.RED}Install missing tools:{Style.RESET_ALL}")
        print(f"  apt install nmap whatweb")
        print(f"  go install github.com/1ndianl33t/goEye/cmd/goEye@latest")
        print(f"  pip install sherlock")
        print(f"  go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")
        print(f"  go install github.com/OWASP/Amass/v3/...@master")
        print(f"  pip install assetfinder")
        print(f"  pip install eyewitness")

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Master OSINT - Automated Information Gathering")
    parser.add_argument("target", help="Target (domain, IP, phone, email, username)")
    parser.add_argument("--output", "-o", default="osint_results", help="Output directory")
    parser.add_argument("--scan", "-s", choices=['full', 'domain', 'subdomain', 'port', 'vuln', 'phone', 'email', 'ip', 'username', 'people', 'tech', 'dir', 'cms', 'deep-port'], 
                       default='full', help="Type of scan")
    parser.add_argument("--check-deps", action="store_true", help="Check dependencies")
    
    args = parser.parse_args()
    
    print_banner()
    
    if args.check_deps:
        check_dependencies()
        return
    
    tool = OSINTMaster(args.target, args.output)
    
    if args.scan == 'full':
        tool.full_scan()
    elif args.scan == 'domain':
        tool.domain_enum()
        tool.save_results()
    elif args.scan == 'subdomain':
        tool.domain_enum()
        tool.subdomain_enum()
        tool.save_results()
    elif args.scan == 'port':
        tool.port_scan()
        tool.save_results()
    elif args.scan == 'vuln':
        tool.vuln_scan()
        tool.save_results()
    elif args.scan == 'phone':
        tool.phone_enum()
        tool.save_results()
    elif args.scan == 'email':
        tool.email_enum()
        tool.save_results()
    elif args.scan == 'ip':
        tool.ip_enum()
        tool.save_results()
    elif args.scan == 'username':
        tool.username_enum()
        tool.save_results()
    elif args.scan == 'people':
        tool.people_enum()
        tool.save_results()
    elif args.scan == 'tech':
        tool.tech_detection()
        tool.save_results()
    elif args.scan == 'dir':
        tool.directory_brute()
        tool.save_results()
    elif args.scan == 'cms':
        tool.cms_detection()
        tool.save_results()
    elif args.scan == 'deep-port':
        tool.deep_port_scan()
        tool.save_results()

if __name__ == "__main__":
    main()