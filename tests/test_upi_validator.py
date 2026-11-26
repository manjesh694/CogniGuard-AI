"""
Unit and Integration Tests for CogniGuard AI - UPI QR Code & Fraud Validator
"""

import os
import sys
import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from agent.upi_validator import (
    parse_upi_payload,
    validate_utr_number,
    validate_upi_payment_qr,
)
from agent import api_bridge
from agent.api_bridge import UpiValidateRequest, validate_upi_endpoint


def test_parse_upi_payload():
    """Test extracting query parameters from upi://pay URI."""
    url = "upi://pay?pa=shop@okhdfcbank&pn=SuperStore&mc=5411&am=150.00&cu=INR"
    params = parse_upi_payload(url)
    assert params["pa"] == "shop@okhdfcbank"
    assert params["pn"] == "SuperStore"
    assert params["mc"] == "5411"
    assert params["am"] == "150.00"


def test_validate_utr_number_authentic_and_forged():
    """Test standard 12-digit NPCI UTR validation."""
    # 1. Authentic 12-digit numeric
    auth = validate_utr_number("432198765432")
    assert auth["valid"] is True
    assert auth["risk_score"] == 0.05

    # 2. Forged short UTR (photoshop artifact)
    short = validate_utr_number("998822")
    assert short["valid"] is False
    assert short["risk_score"] >= 0.95

    # 3. Alphanumeric artifact
    alpha = validate_utr_number("1234ABCD5678")
    assert alpha["valid"] is False
    assert alpha["risk_score"] >= 0.95


def test_disguised_merchant_trap():
    """Test detecting personal account disguised as government/utility entity."""
    scam_url = "upi://pay?pa=scammer99@paytm&pn=KSEB%20Electricity%20Bill&am=2450.00"
    res = validate_upi_payment_qr(scam_url)
    assert res["is_scam"] is True
    assert res["threat_type"] == "DISGUISED_MERCHANT_TRAP"
    assert res["threat_score"] >= 0.95
    assert "Disguised" in res["warnings"][0] or "High Risk" in res["warnings"][0]


def test_reverse_collect_cashback_trap():
    """Test detecting reverse money-request scam (victim enters PIN to receive money)."""
    scam_url = "upi://pay?pa=fraud@ybl&pn=GiftCenter&am=5000.00&tn=Claim%20Your%20Cashback%20Reward"
    res = validate_upi_payment_qr(scam_url)
    assert res["is_scam"] is True
    assert res["threat_type"] == "REVERSE_COLLECT_DEBIT_SCAM"
    assert res["threat_score"] >= 0.98


def test_verified_authentic_merchant_qr():
    """Test authentic merchant QR with valid NPCI handle and MC code."""
    valid_url = "upi://pay?pa=tatasky@okaxis&pn=Tata%20Play%20DTH&mc=4899&am=499.00"
    res = validate_upi_payment_qr(valid_url)
    assert res["is_scam"] is False
    assert res["verdict"] == "VERIFIED_SAFE_PAYMENT"
    assert res["threat_score"] <= 0.10


def test_api_endpoint_upi_validate_with_utr():
    """Test POST /api/v1/upi/validate endpoint with both payload and forged UTR."""
    req = UpiValidateRequest(
        payload="upi://pay?pa=scammer88@paytm&pn=BESCOM%20Power&am=1200",
        utr="1234F"
    )
    res = validate_upi_endpoint(req)
    assert res["is_scam"] is True
    assert "utr_validation" in res
    assert res["utr_validation"]["valid"] is False
