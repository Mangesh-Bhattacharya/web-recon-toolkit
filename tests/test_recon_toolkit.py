"""Unit tests for recon_toolkit.py — severity assessment, output parsing,
and report generation. These never invoke nmap/ffuf/nuclei; they exercise
the parsing/scoring logic against crafted fixture files, and mock subprocess
for the "tool not installed" paths."""

import csv
import json
import subprocess

import pytest

from recon_toolkit import ReconToolkit


@pytest.fixture
def toolkit(tmp_path):
    return ReconToolkit(target="example.com", output_dir=str(tmp_path))


# ---------------------------------------------------------------------------
# Severity assessment
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("port,service,expected", [
    ("21", "ftp", "HIGH"),
    ("3389", "ms-wbt-server", "HIGH"),
    ("80", "telnet", "HIGH"),  # sensitive service name wins even on an unusual port
    ("22", "ssh", "MEDIUM"),   # <1024, not high-risk
    ("8080", "http-proxy", "LOW"),  # >=1024, not high-risk
])
def test_assess_port_severity(toolkit, port, service, expected):
    assert toolkit._assess_port_severity(port, service) == expected


@pytest.mark.parametrize("status,expected", [
    (200, "MEDIUM"),
    (204, "MEDIUM"),
    (401, "HIGH"),
    (403, "HIGH"),
    (301, "LOW"),
    (500, "LOW"),
])
def test_assess_ffuf_severity(toolkit, status, expected):
    assert toolkit._assess_ffuf_severity(status) == expected


# ---------------------------------------------------------------------------
# Nmap XML parsing
# ---------------------------------------------------------------------------

NMAP_XML_OPEN_PORT = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <port protocol="tcp" portid="21">
      <state state="open"/>
      <service name="ftp" version="vsftpd 3.0.3"/>
    </port>
    <port protocol="tcp" portid="8080">
      <state state="closed"/>
      <service name="http-proxy"/>
    </port>
  </host>
</nmaprun>
"""


def test_parse_nmap_xml_only_includes_open_ports(toolkit, tmp_path):
    xml_file = tmp_path / "nmap.xml"
    xml_file.write_text(NMAP_XML_OPEN_PORT)

    findings = toolkit._parse_nmap_xml(str(xml_file))

    assert len(findings) == 1
    finding = findings[0]
    assert finding["tool"] == "nmap"
    assert finding["port"] == "21"
    assert finding["service"] == "ftp"
    assert finding["severity"] == "HIGH"
    assert "vsftpd" in finding["description"]


def test_parse_nmap_xml_missing_file_returns_empty_list(toolkit, tmp_path):
    assert toolkit._parse_nmap_xml(str(tmp_path / "does_not_exist.xml")) == []


# ---------------------------------------------------------------------------
# ffuf JSON parsing
# ---------------------------------------------------------------------------

def test_parse_ffuf_json(toolkit, tmp_path):
    ffuf_file = tmp_path / "ffuf.json"
    ffuf_file.write_text(json.dumps({
        "results": [
            {"url": "http://example.com/admin", "status": 403, "length": 512},
            {"url": "http://example.com/index", "status": 200, "length": 1024},
        ]
    }))

    findings = toolkit._parse_ffuf_json(str(ffuf_file))

    assert len(findings) == 2
    assert findings[0]["severity"] == "HIGH"    # 403
    assert findings[1]["severity"] == "MEDIUM"  # 200
    assert all(f["tool"] == "ffuf" for f in findings)


def test_parse_ffuf_json_missing_file_returns_empty_list(toolkit, tmp_path):
    assert toolkit._parse_ffuf_json(str(tmp_path / "does_not_exist.json")) == []


# ---------------------------------------------------------------------------
# Nuclei JSON-lines parsing
# ---------------------------------------------------------------------------

def test_parse_nuclei_json(toolkit, tmp_path):
    nuclei_file = tmp_path / "nuclei.json"
    nuclei_file.write_text(
        json.dumps({
            "template-id": "exposed-panel",
            "info": {"name": "Exposed Admin Panel", "severity": "high",
                      "description": "Admin panel is publicly accessible"},
            "matched-at": "http://example.com/admin",
        }) + "\n"
    )

    findings = toolkit._parse_nuclei_json(str(nuclei_file))

    assert len(findings) == 1
    finding = findings[0]
    assert finding["tool"] == "nuclei"
    assert finding["severity"] == "HIGH"  # upper-cased from "high"
    assert finding["template"] == "exposed-panel"


def test_parse_nuclei_json_skips_blank_lines(toolkit, tmp_path):
    nuclei_file = tmp_path / "nuclei.json"
    nuclei_file.write_text("\n\n" + json.dumps({
        "template-id": "t1", "info": {"name": "n", "severity": "low"},
    }) + "\n\n")

    findings = toolkit._parse_nuclei_json(str(nuclei_file))
    assert len(findings) == 1


# ---------------------------------------------------------------------------
# "Tool not installed" graceful degradation
# ---------------------------------------------------------------------------

def test_run_nmap_missing_binary_returns_empty_list_without_raising(toolkit, monkeypatch):
    def _raise_not_found(*args, **kwargs):
        raise FileNotFoundError("nmap not found")

    monkeypatch.setattr(subprocess, "run", _raise_not_found)
    assert toolkit.run_nmap() == []


def test_run_ffuf_without_wordlist_skips_and_returns_empty_list(toolkit):
    assert toolkit.run_ffuf(wordlist=None) == []


def test_run_nuclei_missing_binary_returns_empty_list_without_raising(toolkit, monkeypatch):
    def _raise_not_found(*args, **kwargs):
        raise FileNotFoundError("nuclei not found")

    monkeypatch.setattr(subprocess, "run", _raise_not_found)
    assert toolkit.run_nuclei() == []


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def test_generate_reports_writes_json_and_csv(toolkit, tmp_path):
    toolkit.results["findings"] = [
        {"tool": "nmap", "type": "open_port", "severity": "HIGH", "port": "21"},
        {"tool": "ffuf", "type": "directory_found", "severity": "MEDIUM", "url": "http://x/admin"},
    ]

    toolkit.generate_reports()

    json_files = list(tmp_path.glob("report_*.json"))
    csv_files = list(tmp_path.glob("report_*.csv"))
    assert len(json_files) == 1
    assert len(csv_files) == 1

    with open(json_files[0], encoding="utf-8") as f:
        saved = json.load(f)
    assert saved["target"] == "example.com"
    assert len(saved["findings"]) == 2

    with open(csv_files[0], newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2


def test_generate_reports_with_no_findings_skips_csv(toolkit, tmp_path):
    toolkit.generate_reports()
    assert list(tmp_path.glob("report_*.json"))
    assert not list(tmp_path.glob("report_*.csv"))
