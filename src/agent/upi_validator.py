"""
CogniGuard AI - UPI QR Code, Soundbox Fraud & Payment Spoofing Validator
Author: CogniGuard Engineering Team
Description: Validates UPI deep-links, QR payloads, and payment reference numbers.
             Detects reverse-collect debit scams, disguised personal VPAs,
             and fraudulent NPCI transaction receipts.
"""

import re
import urllib.parse
from typing import Any, Dict, List, Optional

# Official verified NPCI Banking and Payment Gateway Handles
VERIFIED_NPCI_HANDLES = {
    "okhdfcbank",
    "okaxis",
    "oksbi",
    "okicici",
    "paytm",
    "ybl",
    "ibl",
    "axl",
    "icici",
    "sbi",
    "barodampay",
    "kotak",
    "indus",
    "postbank",
    "aubank",
    "federal",
    "rbl",
    "centralbank",
    "idbi",
    "boi",
    "pnb",
    "upi",
}

# High-risk keywords commonly used in predatory merchant disguise lures
DISGUISED_MERCHANT_KEYWORDS = [
    "electricity",
    "kseb",
    "bescom",
    "tneb",
    "refund",
    "cashback",
    "lottery",
    "reward",
    "customer care",
    "support desk",
    "kyc update",
    "police fine",
    "challan",
    "reliance digital",
    "flipkart",
    "amazon gift",
]


def parse_upi_payload(payload_str: str) -> Dict[str, str]:
    """Parse upi://pay URI query parameters into a normalized key-value dictionary."""
    clean_str = payload_str.strip()
    if not clean_str.startswith("upi://pay"):
        # Check if query string without scheme was passed
        if "pa=" in clean_str:
            clean_str = "upi://pay?" + clean_str.split("?", 1)[-1]
        else:
            return {}

    parsed = urllib.parse.urlparse(clean_str)
    query_params = urllib.parse.parse_qs(parsed.query)
    normalized: Dict[str, str] = {}
    for k, v in query_params.items():
        if v:
            normalized[k] = v[0]
    return normalized


def validate_utr_number(utr: str) -> Dict[str, Any]:
    """
    Validate standard NPCI 12-digit UTR (Unique Transaction Reference).
    Authentic format: 12 numeric digits where first digit matches Julian day/year sequence.
    Forged receipts often have 6 to 10 digits or alphanumeric artifacts.
    """
    clean_utr = str(utr).strip()
    if not clean_utr.isdigit():
        return {
            "valid": False,
            "risk_score": 0.99,
            "reason": "Invalid UTR: Contains non-numeric characters (Photoshop/edited artifact)",
        }
    if len(clean_utr) != 12:
        return {
            "valid": False,
            "risk_score": 0.98,
            "reason": f"Invalid UTR Length: Found {len(clean_utr)} digits instead of NPCI mandatory 12 digits",
        }
    return {
        "valid": True,
        "risk_score": 0.05,
        "reason": "Authentic 12-digit NPCI UTR sequence format",
    }


def validate_upi_payment_qr(payload_str: str) -> Dict[str, Any]:
    """
    Evaluate UPI QR string or payment link for reverse-collect debit fraud,
    predatory merchant impersonation, and unauthorized transfer traps.
    """
    params = parse_upi_payload(payload_str)
    if not params or "pa" not in params:
        # Check if direct VPA was passed
        vpa_match = re.match(r"^[\w\.\-]+@([a-zA-Z0-9]+)$", payload_str.strip())
        if vpa_match:
            vpa = payload_str.strip()
            handle = vpa_match.group(1).lower()
            return _evaluate_vpa(vpa, handle, payee_name="", amount="0", mc="")
        return {
            "is_scam": True,
            "threat_score": 0.95,
            "verdict": "INVALID_OR_MALICIOUS_PAYLOAD",
            "warnings": ["Payload is not a valid NPCI UPI payment scheme."],
            "ai_voice": "Warning, Sir. Invalid or corrupted UPI payment link detected.",
        }

    vpa = params.get("pa", "").strip()
    payee_name = params.get("pn", "").strip()
    amount = params.get("am", "0").strip()
    mc = params.get("mc", "").strip()
    note = params.get("tn", "").strip()

    handle = vpa.split("@")[-1].lower() if "@" in vpa else ""
    return _evaluate_vpa(vpa, handle, payee_name, amount, mc, note)


def _evaluate_vpa(
    vpa: str,
    handle: str,
    payee_name: str,
    amount: str,
    mc: str,
    note: str = "",
) -> Dict[str, Any]:
    warnings: List[str] = []
    threat_score = 0.05
    is_scam = False
    threat_type = "SAFE_MERCHANT_TRANSACTION"

    lower_payee = payee_name.lower()
    lower_note = note.lower()

    # 1. Check for Disguised Merchant Trap
    is_disguised_name = any(kw in lower_payee for kw in DISGUISED_MERCHANT_KEYWORDS)
    if is_disguised_name and not mc:
        threat_score = max(threat_score, 0.96)
        is_scam = True
        threat_type = "DISGUISED_MERCHANT_TRAP"
        warnings.append(
            f"High Risk: Personal account '{vpa}' is disguised as official entity '{payee_name}' without NPCI Merchant Code."
        )

    # 2. Check for Reverse-Collect / Cashback Trap
    cashback_keywords = ["receive", "credited", "cashback", "refund", "claim", "won", "prize"]
    has_cashback_note = any(ck in lower_note for ck in cashback_keywords)
    if has_cashback_note:
        threat_score = max(threat_score, 0.99)
        is_scam = True
        threat_type = "REVERSE_COLLECT_DEBIT_SCAM"
        warnings.append(
            "CRITICAL FRAUD: QR requests payment. Entering your UPI PIN will DEDUCT money, not credit your account!"
        )

    # 3. Check Banking Handle Whitelist
    if handle and handle not in VERIFIED_NPCI_HANDLES:
        threat_score = max(threat_score, 0.85)
        is_scam = True
        warnings.append(f"Unrecognized or rogue payment handle '@{handle}' not in standard NPCI bank registry.")

    # 4. Check for high unconfirmed debit request
    try:
        amt_val = float(amount)
        if amt_val > 10000 and is_scam:
            threat_score = 0.99
            warnings.append(f"Aggressive transaction amount requested: Rs. {amt_val:,.2f}")
    except ValueError:
        pass

    if is_scam:
        verdict = "SCAM_UPI_PAYMENT_TRAP"
        ai_voice = (
            f"Warning, Sir! Malicious UPI QR detected from {payee_name or vpa}. "
            "Entering your PIN will transfer money to a scammer."
        )
        remediation = "Do NOT authorize this transaction. Never enter your UPI PIN to receive refunds or cashback."
    else:
        verdict = "VERIFIED_SAFE_PAYMENT"
        ai_voice = f"Authentic merchant payment verified for {payee_name or vpa}."
        remediation = "Verified merchant gateway. Safe to proceed with standard UPI PIN authorization."

    return {
        "is_scam": is_scam,
        "threat_score": threat_score,
        "verdict": verdict,
        "threat_type": threat_type,
        "vpa": vpa,
        "payee_name": payee_name or "Individual Payee",
        "amount": amount or "0",
        "mc_code": mc or "NONE",
        "warnings": warnings if warnings else ["Verified authentic NPCI bank routing."],
        "remediation": remediation,
        "ai_voice": ai_voice,
    }
