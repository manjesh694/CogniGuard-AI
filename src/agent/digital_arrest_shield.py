"""
CogniGuard AI - Digital Arrest & Law Enforcement Impersonation Scam Shield
Author: CogniGuard Engineering Team
Description: Detects India's #1 cyber scam: scammers posing as CBI, ED, Police,
             TRAI, or Customs coercing citizens into 'Digital Arrest' video calls
             or transferring funds to fake 'RBI Verification Accounts'.
"""

import re
from datetime import datetime
from typing import Any, Dict, List, Optional

# Official advisories by Indian Cyber Crime Coordination Centre (I4C) & CBI
OFFICIAL_ADVISORY = (
    "LEGAL NOTICE: Under Indian Law, 'Digital Arrest' DOES NOT EXIST. Neither the "
    "CBI, Enforcement Directorate (ED), State Police, nor the Supreme Court of India "
    "issues arrest warrants over WhatsApp, conducts video interrogations via Skype, "
    "or demands funds transferred into 'Safe Custody' or 'RBI Verification' accounts."
)

DIGITAL_ARREST_PATTERNS = [
    (r"\bdigital\s*arrest\b", "DIGITAL_ARREST_DIRECT_CLAIM", 40),
    (r"\b(cbi|central\s*bureau\s*of\s*investigation)\b", "CBI_IMPERSONATION", 30),
    (r"\b(enforcement\s*directorate|ed\s*office|ed\s*directorate)\b", "ED_IMPERSONATION", 30),
    (r"\b(customs|fedex|dhl|parcel|courier)\s*(?:department|officer|seizure|narcotics|drugs|passport)\b", "ILLEGAL_COURIER_EXTORTION", 35),
    (r"\b(mumbai|delhi|bangalore|cyber)\s*crime\s*branch\b", "POLICE_CRIME_BRANCH_IMPERSONATION", 30),
    (r"\b(skype|zoom|whatsapp\s*video)\s*(?:call|statement|interrogation|verification)\b", "REMOTE_VIDEO_COERCION", 25),
    (r"\b(rbi|reserve\s*bank)\s*(?:safe|security|verification|clearing)\s*(?:account|vault)\b", "FAKE_RBI_VERIFICATION_ACCOUNT", 40),
    (r"\b(national\s*security|secrecy\s*act|confidential\s*investigation)\b", "SECRECY_COERCION_ISOLATION", 25),
    (r"\b(arrest\s*warrant|court\s*summons|non-bailable)\b", "FAKE_WARRANT_INTIMIDATION", 25),
    (r"\b(sim\s*block|trai\s*disconnection|aadhaar\s*linked\s*crime)\b", "TRAI_DISCONNECTION_THREAT", 25),
]


class DigitalArrestShield:
    """Evaluates inbound phone messages, transcripts, and emails for law enforcement impersonation."""

    def __init__(self):
        self.compiled_rules = [
            (re.compile(pattern, re.IGNORECASE), flag_name, weight)
            for pattern, flag_name, weight in DIGITAL_ARREST_PATTERNS
        ]

    def scan_message(self, text: str, suspect_phone: Optional[str] = None) -> Dict[str, Any]:
        """Scans message content for high-pressure impersonation extortion patterns."""
        if not text or not text.strip():
            return {
                "verdict": "SAFE",
                "risk_score": 0,
                "threat_level": "LOW",
                "is_scam": False,
                "matched_flags": [],
                "legal_advisory": None,
                "emergency_action": "No threat indicators detected."
            }

        matched_flags: List[Dict[str, Any]] = []
        total_risk = 0

        for regex, flag_name, weight in self.compiled_rules:
            matches = regex.findall(text)
            if matches:
                total_risk += weight
                matched_flags.append({
                    "flag": flag_name,
                    "weight": weight,
                    "matched_snippet": matches[0] if isinstance(matches[0], str) else matches[0][0]
                })

        risk_score = min(100, total_risk)

        if risk_score >= 60:
            verdict = "CRITICAL_DIGITAL_ARREST_SCAM"
            threat_level = "CRITICAL_EMERGENCY"
            action = (
                "DO NOT SEND MONEY. DO NOT JOIN VIDEO CALL. Disconnect immediately. "
                "Dial 1930 to alert the National Cyber Crime Helpline, or register a complaint at cybercrime.gov.in."
            )
        elif risk_score >= 30:
            verdict = "SUSPECTED_EXTORTION_IMPERSONATION"
            threat_level = "HIGH"
            action = (
                "Exercise extreme caution. Verify caller identity by visiting your nearest local police station. "
                "Never share OTPs or bank statements."
            )
        else:
            verdict = "SAFE_INFORMATIONAL"
            threat_level = "LOW"
            action = "No coercive police/law enforcement extortion markers found."

        return {
            "verdict": verdict,
            "risk_score": risk_score,
            "threat_level": threat_level,
            "is_scam": risk_score >= 30,
            "suspect_phone": suspect_phone,
            "matched_flags": matched_flags,
            "legal_advisory": OFFICIAL_ADVISORY if risk_score >= 30 else None,
            "emergency_action": action,
            "timestamp": datetime.now().isoformat()
        }


def generate_cybercrime_complaint(
    incident_data: Dict[str, Any],
    victim_name: Optional[str] = None,
    suspect_contact: Optional[str] = None
) -> str:
    """Generates a formal complaint document formatted for the Indian National Cyber Crime Portal (1930)."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    v_name = victim_name or "Affected Citizen"
    s_contact = suspect_contact or incident_data.get("suspect_phone") or "Unknown Suspect"
    verdict = incident_data.get("verdict", "CYBER_FRAUD_INCIDENT")
    score = incident_data.get("risk_score", 0)

    flags_text = "\n".join([f"- {f['flag']}: '{f['matched_snippet']}'" for f in incident_data.get("matched_flags", [])]) or "None"

    report = f"""================================================================================
FORMAL CYBER FRAUD INCIDENT REPORT (COMPLIANT WITH I4C / NCRP FORM 1930)
Generated by: CogniGuard AI Autonomous Defense System v1.0.4
================================================================================
Date & Time of Incident : {now}
Complainant Identifier   : {v_name}
Suspected Actor Contact  : {s_contact}
Threat Category          : {verdict}
Calculated Risk Severity : {score}/100 [{incident_data.get('threat_level', 'HIGH')}]

--- INCIDENT SUMMARY & FORENSIC EVIDENCE ---
The complainant was targeted via high-pressure impersonation tactics.
CogniGuard AI automated heuristic scanners intercepted the following red-flag vectors:
{flags_text}

--- LEGAL JURISPRUDENCE REFERENCE ---
{OFFICIAL_ADVISORY}

--- REQUESTED LAW ENFORCEMENT ACTIONS ---
1. Immediate freezing of suspect bank accounts / UPI handles linked to {s_contact}.
2. Preservation of call data records (CDR) and IP metadata under Section 91 CrPC.
3. FIR registration under Sections 419, 420 IPC read with Section 66D of the IT Act 2000.

================================================================================
Generated for submission to: https://cybercrime.gov.in / National Helpline 1930
================================================================================
"""
    return report.strip()
