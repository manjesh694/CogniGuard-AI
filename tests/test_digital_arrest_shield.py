"""
CogniGuard AI - Automated Tests for Digital Arrest & Extortion Shield
Author: CogniGuard Engineering Team
"""

import pytest
from src.agent.digital_arrest_shield import (
    DigitalArrestShield,
    generate_cybercrime_complaint,
    OFFICIAL_ADVISORY
)


def test_digital_arrest_critical_scam():
    shield = DigitalArrestShield()
    scam_text = (
        "This is Officer Rathore from CBI. An arrest warrant has been issued against your Aadhaar card "
        "in a money laundering case. You are placed under Digital Arrest. Join Skype video call immediately "
        "and transfer funds to the RBI safe verification account for clearance."
    )
    res = shield.scan_message(scam_text, suspect_phone="+91-9876543210")

    assert res["is_scam"] is True
    assert res["risk_score"] >= 60
    assert res["verdict"] == "CRITICAL_DIGITAL_ARREST_SCAM"
    assert res["threat_level"] == "CRITICAL_EMERGENCY"
    assert "1930" in res["emergency_action"]
    assert res["legal_advisory"] == OFFICIAL_ADVISORY


def test_customs_courier_extortion():
    shield = DigitalArrestShield()
    courier_text = (
        "FedEx Customs Department notice: Your illegal courier containing narcotics and fake passports "
        "has been seized by Mumbai Crime Branch. Contact investigator on WhatsApp."
    )
    res = shield.scan_message(courier_text)

    assert res["is_scam"] is True
    assert res["risk_score"] >= 30
    assert any(f["flag"] == "ILLEGAL_COURIER_EXTORTION" for f in res["matched_flags"])


def test_benign_message():
    shield = DigitalArrestShield()
    normal_text = "Dear Customer, your salary of INR 50,000 has been credited to your account on 01-Nov."
    res = shield.scan_message(normal_text)

    assert res["is_scam"] is False
    assert res["risk_score"] == 0
    assert res["verdict"] == "SAFE_INFORMATIONAL"
    assert res["legal_advisory"] is None


def test_empty_message():
    shield = DigitalArrestShield()
    res = shield.scan_message("")
    assert res["is_scam"] is False
    assert res["risk_score"] == 0
    assert res["verdict"] == "SAFE"


def test_cybercrime_complaint_report():
    shield = DigitalArrestShield()
    scam_text = "CBI Digital Arrest warrant issued. Transfer money to RBI verification account."
    scan_res = shield.scan_message(scam_text, suspect_phone="+91-9999888877")

    complaint = generate_cybercrime_complaint(
        scan_res,
        victim_name="Rahul Sharma",
        suspect_contact="+91-9999888877"
    )

    assert "FORMAL CYBER FRAUD INCIDENT REPORT" in complaint
    assert "Rahul Sharma" in complaint
    assert "+91-9999888877" in complaint
    assert "1930" in complaint
    assert "Section 66D" in complaint


def test_api_digital_arrest_endpoint():
    from src.agent.api_bridge import scan_digital_arrest_endpoint, DigitalArrestScanRequest
    req = DigitalArrestScanRequest(
        text="Mumbai Police Crime Branch courier seized containing narcotics. You are under digital arrest.",
        suspect_phone="+91-9123456789"
    )
    res = scan_digital_arrest_endpoint(req)
    assert res["is_scam"] is True
    assert res["risk_score"] >= 40
    assert "EXTORTION" in res["verdict"] or "SCAM" in res["verdict"]


def test_api_complaint_endpoint():
    from src.agent.api_bridge import generate_complaint_endpoint, ComplaintGenerateRequest
    req = ComplaintGenerateRequest(
        incident_data={
            "verdict": "CRITICAL_DIGITAL_ARREST_SCAM",
            "risk_score": 85,
            "threat_level": "CRITICAL_EMERGENCY",
            "matched_flags": [{"flag": "DIGITAL_ARREST_DIRECT_CLAIM", "matched_snippet": "digital arrest"}]
        },
        victim_name="Anita Roy",
        suspect_contact="+91-8888777766"
    )
    res = generate_complaint_endpoint(req)
    assert res["status"] == "SUCCESS"
    assert "Anita Roy" in res["complaint_document"]
    assert "Section 66D" in res["complaint_document"]
