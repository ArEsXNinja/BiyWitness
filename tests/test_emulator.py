#!/usr/bin/env python3
"""
test_emulator.py — Automated verification test for BitWitness Behavioral Emulation.
"""
import os
import sys
import json
import tempfile

# Ensure modules directory is importable
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
MODULES_DIR = os.path.join(PROJECT_ROOT, "modules")
if MODULES_DIR not in sys.path:
    sys.path.insert(0, MODULES_DIR)

from emulator import emulate_binary, SPEAKEASY_AVAILABLE, calculate_emulation_risk
from report_generator import calculate_risk_score, generate_json_report, generate_html_report, generate_pdf_report

def test_emulation_on_system_binary():
    print("[TEST 1] Testing Behavioral Emulation on system binary...")
    target = r"C:\Windows\System32\cmd.exe"
    if not os.path.isfile(target):
        target = sys.executable

    res = emulate_binary(target, timeout=10)
    assert res is not None, "Emulation returned None"
    assert res.get("status") in ("success", "fallback"), f"Unexpected status: {res.get('status')}"
    print(f"  [+] Status: {res.get('status')}")
    print(f"  [+] Engine: {res.get('engine')}")
    print(f"  [+] Arch: {res.get('arch')}")
    print(f"  [+] Behavioral Score: {res.get('behavioral_score')}/100 — {res.get('verdict')}")
    print(f"  [+] Intercepted APIs: {len(res.get('api_events', []))}")
    print(f"  [+] MITRE Techniques: {len(res.get('mitre_techniques', []))}")
    print("  --> PASS: Emulation executed successfully.")
    return res

def test_risk_scoring_and_reports(emu_res):
    print("\n[TEST 2] Testing Risk Scoring and Report Integration...")
    analysis_data = {
        "_file_path": r"C:\Windows\System32\cmd.exe",
        "file_info": {"file_name": "cmd.exe", "full_path": r"C:\Windows\System32\cmd.exe", "size_bytes": 100000, "size_human": "100 KB"},
        "hashes": {"md5": "d41d8cd98f00b204e9800998ecf8427e", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        "emulation": emu_res
    }

    # 1. Risk Score
    score = calculate_risk_score(analysis_data)
    print(f"  [+] Calculated Risk Score: {score}/100")
    assert 0 <= score <= 100, f"Invalid score range: {score}"

    with tempfile.TemporaryDirectory() as tmpdir:
        # 2. JSON Report
        json_path = os.path.join(tmpdir, "report.json")
        res_json = generate_json_report(analysis_data, json_path)
        assert os.path.isfile(json_path), "JSON report file was not created"
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            assert "emulation" in data["analysis"], "Emulation data missing in JSON report"
        print(f"  [+] JSON report verified: {res_json}")

        # 3. HTML Report
        html_path = os.path.join(tmpdir, "report.html")
        res_html = generate_html_report(analysis_data, html_path)
        assert os.path.isfile(html_path), "HTML report file was not created"
        with open(html_path, "r", encoding="utf-8") as f:
            html_content = f.read()
            assert "Behavioral Emulation &amp; Micro-Sandbox" in html_content, "Emulation section missing in HTML"
        print(f"  [+] HTML report verified: {res_html}")

        # 4. PDF Report
        pdf_path = os.path.join(tmpdir, "report.pdf")
        res_pdf = generate_pdf_report(analysis_data, pdf_path)
        assert os.path.isfile(pdf_path), "PDF report file was not created"
        assert os.path.getsize(pdf_path) > 1000, "PDF report appears corrupt or empty"
        print(f"  [+] PDF report verified: {res_pdf}")

    print("  --> PASS: All reports generated with Emulation section.")

if __name__ == "__main__":
    print("=" * 60)
    print("  BitWitness Emulation Engine Test Suite")
    print("=" * 60)
    emu_data = test_emulation_on_system_binary()
    test_risk_scoring_and_reports(emu_data)
    print("\n" + "=" * 60)
    print("  ALL VERIFICATION TESTS PASSED SUCCESSFULLY!")
    print("=" * 60)
