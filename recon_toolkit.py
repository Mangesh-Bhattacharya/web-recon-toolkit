#!/usr/bin/env python3
"""
Web Recon & Reporting Toolkit
Orchestrates Nmap, ffuf, and Nuclei for automated security scanning
"""

import subprocess
import json
import csv
import argparse
import sys
import os
from datetime import datetime
from typing import Dict, List, Any
import defusedxml.ElementTree as ET


class ReconToolkit:
    def __init__(self, target: str, output_dir: str = "reports"):
        self.target = target
        self.output_dir = output_dir
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.results = {
            "target": target,
            "scan_time": datetime.now().isoformat(),
            "findings": []
        }
        
        os.makedirs(output_dir, exist_ok=True)
    
    def run_nmap(self, ports: str = "1-1000") -> List[Dict]:
        """Run Nmap port scan"""
        print(f"[*] Running Nmap scan on {self.target}...")
        findings = []
        
        try:
            # Run Nmap with XML output
            nmap_file = f"{self.output_dir}/nmap_{self.timestamp}.xml"
            cmd = [
                "nmap", "-sV", "-sC", 
                "-p", ports,
                "-oX", nmap_file,
                self.target
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                findings = self._parse_nmap_xml(nmap_file)
                print(f"[+] Nmap scan complete: {len(findings)} findings")
            else:
                print(f"[-] Nmap scan failed: {result.stderr}")
                
        except FileNotFoundError:
            print("[-] Nmap not found. Skipping Nmap scan.")
        except subprocess.TimeoutExpired:
            print("[-] Nmap scan timed out.")
        except Exception as e:
            print(f"[-] Nmap error: {str(e)}")
        
        return findings
    
    def _parse_nmap_xml(self, xml_file: str) -> List[Dict]:
        """Parse Nmap XML output"""
        findings = []
        
        try:
            tree = ET.parse(xml_file)
            root = tree.getroot()
            
            for host in root.findall('.//host'):
                for port in host.findall('.//port'):
                    state = port.find('state')
                    service = port.find('service')
                    
                    if state is not None and state.get('state') == 'open':
                        portid = port.get('portid')
                        protocol = port.get('protocol')
                        service_name = service.get('name', 'unknown') if service is not None else 'unknown'
                        version = service.get('version', '') if service is not None else ''
                        
                        finding = {
                            "tool": "nmap",
                            "type": "open_port",
                            "severity": self._assess_port_severity(portid, service_name),
                            "port": portid,
                            "protocol": protocol,
                            "service": service_name,
                            "version": version,
                            "description": f"Open port {portid}/{protocol} running {service_name} {version}".strip()
                        }
                        findings.append(finding)
        
        except Exception as e:
            print(f"[-] Error parsing Nmap XML: {str(e)}")
        
        return findings
    
    def _assess_port_severity(self, port: str, service: str) -> str:
        """Assess severity based on port and service"""
        high_risk_ports = ['21', '23', '445', '3389', '5900']
        sensitive_services = ['telnet', 'ftp', 'smb', 'rdp', 'vnc']
        
        if port in high_risk_ports or service.lower() in sensitive_services:
            return "HIGH"
        elif int(port) < 1024:
            return "MEDIUM"
        else:
            return "LOW"
    
    def run_ffuf(self, wordlist: str = None) -> List[Dict]:
        """Run ffuf directory fuzzing"""
        print(f"[*] Running ffuf directory fuzzing on {self.target}...")
        findings = []
        
        if not wordlist:
            print("[-] No wordlist provided. Skipping ffuf scan.")
            return findings
        
        try:
            ffuf_file = f"{self.output_dir}/ffuf_{self.timestamp}.json"
            cmd = [
                "ffuf",
                "-u", f"http://{self.target}/FUZZ",
                "-w", wordlist,
                "-mc", "200,204,301,302,307,401,403",
                "-o", ffuf_file,
                "-of", "json",
                "-t", "50"
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                findings = self._parse_ffuf_json(ffuf_file)
                print(f"[+] ffuf scan complete: {len(findings)} findings")
            else:
                print(f"[-] ffuf scan failed: {result.stderr}")
                
        except FileNotFoundError:
            print("[-] ffuf not found. Skipping ffuf scan.")
        except subprocess.TimeoutExpired:
            print("[-] ffuf scan timed out.")
        except Exception as e:
            print(f"[-] ffuf error: {str(e)}")
        
        return findings
    
    def _parse_ffuf_json(self, json_file: str) -> List[Dict]:
        """Parse ffuf JSON output"""
        findings = []
        
        try:
            with open(json_file, 'r') as f:
                data = json.load(f)
            
            for result in data.get('results', []):
                status = result.get('status')
                url = result.get('url')
                length = result.get('length')
                
                finding = {
                    "tool": "ffuf",
                    "type": "directory_found",
                    "severity": self._assess_ffuf_severity(status),
                    "url": url,
                    "status_code": status,
                    "content_length": length,
                    "description": f"Found endpoint: {url} (Status: {status}, Length: {length})"
                }
                findings.append(finding)
        
        except Exception as e:
            print(f"[-] Error parsing ffuf JSON: {str(e)}")
        
        return findings
    
    def _assess_ffuf_severity(self, status: int) -> str:
        """Assess severity based on HTTP status code"""
        if status in [200, 204]:
            return "MEDIUM"
        elif status in [401, 403]:
            return "HIGH"
        else:
            return "LOW"
    
    def run_nuclei(self, templates: str = None) -> List[Dict]:
        """Run Nuclei vulnerability scanner"""
        print(f"[*] Running Nuclei scan on {self.target}...")
        findings = []
        
        try:
            nuclei_file = f"{self.output_dir}/nuclei_{self.timestamp}.json"
            cmd = [
                "nuclei",
                "-u", f"http://{self.target}",
                "-json",
                "-o", nuclei_file
            ]
            
            if templates:
                cmd.extend(["-t", templates])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            
            if result.returncode == 0 or os.path.exists(nuclei_file):
                findings = self._parse_nuclei_json(nuclei_file)
                print(f"[+] Nuclei scan complete: {len(findings)} findings")
            else:
                print(f"[-] Nuclei scan failed: {result.stderr}")
                
        except FileNotFoundError:
            print("[-] Nuclei not found. Skipping Nuclei scan.")
        except subprocess.TimeoutExpired:
            print("[-] Nuclei scan timed out.")
        except Exception as e:
            print(f"[-] Nuclei error: {str(e)}")
        
        return findings
    
    def _parse_nuclei_json(self, json_file: str) -> List[Dict]:
        """Parse Nuclei JSON output"""
        findings = []
        
        try:
            with open(json_file, 'r') as f:
                for line in f:
                    if line.strip():
                        data = json.loads(line)
                        
                        finding = {
                            "tool": "nuclei",
                            "type": "vulnerability",
                            "severity": data.get('info', {}).get('severity', 'UNKNOWN').upper(),
                            "template": data.get('template-id'),
                            "name": data.get('info', {}).get('name'),
                            "matched_at": data.get('matched-at'),
                            "description": data.get('info', {}).get('description', 'No description')
                        }
                        findings.append(finding)
        
        except Exception as e:
            print(f"[-] Error parsing Nuclei JSON: {str(e)}")
        
        return findings
    
    def run_http_check(self) -> List[Dict]:
        """Simple HTTP availability check"""
        print(f"[*] Running HTTP check on {self.target}...")
        findings = []
        
        try:
            import requests
            
            for scheme in ['http', 'https']:
                url = f"{scheme}://{self.target}"
                try:
                    # nosec B501 -- recon target is arbitrary/often self-signed;
                    # TLS trust is not meaningful for this availability probe.
                    response = requests.get(url, timeout=10, verify=False)  # nosec B501
                    
                    finding = {
                        "tool": "http_check",
                        "type": "http_response",
                        "severity": "INFO",
                        "url": url,
                        "status_code": response.status_code,
                        "headers": dict(response.headers),
                        "description": f"{scheme.upper()} service available (Status: {response.status_code})"
                    }
                    findings.append(finding)
                    
                except requests.exceptions.RequestException:
                    pass
        
        except ImportError:
            print("[-] requests library not found. Skipping HTTP check.")
        except Exception as e:
            print(f"[-] HTTP check error: {str(e)}")
        
        return findings
    
    def generate_reports(self):
        """Generate CSV and JSON reports"""
        # JSON Report
        json_file = f"{self.output_dir}/report_{self.timestamp}.json"
        with open(json_file, 'w') as f:
            json.dump(self.results, f, indent=2)
        print(f"[+] JSON report saved: {json_file}")
        
        # CSV Report
        csv_file = f"{self.output_dir}/report_{self.timestamp}.csv"
        if self.results['findings']:
            keys = set()
            for finding in self.results['findings']:
                keys.update(finding.keys())
            
            with open(csv_file, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=sorted(keys))
                writer.writeheader()
                writer.writerows(self.results['findings'])
            print(f"[+] CSV report saved: {csv_file}")
        
        # Summary
        self._print_summary()
    
    def _print_summary(self):
        """Print scan summary"""
        print("\n" + "="*60)
        print("SCAN SUMMARY")
        print("="*60)
        print(f"Target: {self.target}")
        print(f"Total Findings: {len(self.results['findings'])}")
        
        severity_counts = {}
        for finding in self.results['findings']:
            severity = finding.get('severity', 'UNKNOWN')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        print("\nFindings by Severity:")
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN']:
            if severity in severity_counts:
                print(f"  {severity}: {severity_counts[severity]}")
        print("="*60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Web Recon & Reporting Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument("target", help="Target domain or IP address")
    parser.add_argument("-p", "--ports", default="1-1000", help="Port range for Nmap (default: 1-1000)")
    parser.add_argument("-w", "--wordlist", help="Wordlist for ffuf directory fuzzing")
    parser.add_argument("-t", "--templates", help="Nuclei templates path")
    parser.add_argument("-o", "--output", default="reports", help="Output directory (default: reports)")
    parser.add_argument("--skip-nmap", action="store_true", help="Skip Nmap scan")
    parser.add_argument("--skip-ffuf", action="store_true", help="Skip ffuf scan")
    parser.add_argument("--skip-nuclei", action="store_true", help="Skip Nuclei scan")
    parser.add_argument("--http-only", action="store_true", help="Only run HTTP check")
    
    args = parser.parse_args()
    
    print(f"""
╔═══════════════════════════════════════════════════════════╗
║        Web Recon & Reporting Toolkit v1.0                 ║
║        Target: {args.target:<44} ║
╚═══════════════════════════════════════════════════════════╝
    """)
    
    toolkit = ReconToolkit(args.target, args.output)
    
    if args.http_only:
        toolkit.results['findings'].extend(toolkit.run_http_check())
    else:
        # Run HTTP check
        toolkit.results['findings'].extend(toolkit.run_http_check())
        
        # Run Nmap
        if not args.skip_nmap:
            toolkit.results['findings'].extend(toolkit.run_nmap(args.ports))
        
        # Run ffuf
        if not args.skip_ffuf and args.wordlist:
            toolkit.results['findings'].extend(toolkit.run_ffuf(args.wordlist))
        
        # Run Nuclei
        if not args.skip_nuclei:
            toolkit.results['findings'].extend(toolkit.run_nuclei(args.templates))
    
    # Generate reports
    toolkit.generate_reports()


if __name__ == "__main__":
    main()
