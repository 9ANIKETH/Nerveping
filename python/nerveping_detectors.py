"""
NervePing Detection Modules
Unified detectors for Live Traffic and PCAP Forensics.
"""

import math
from collections import Counter
from pathlib import Path
from typing import List
from nerveping_models import NervePingFlow, NervePingFinding

try:
    import joblib
    from train_models import extract_domain_features

    _MODEL_PATH = Path(__file__).resolve().parent / "models" / "dga_model.joblib"
    _DGA_MODEL = joblib.load(_MODEL_PATH) if _MODEL_PATH.exists() else None
except Exception:
    _DGA_MODEL = None
    extract_domain_features = None


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a domain or string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_c2_beaconing(flows: List[NervePingFlow], sensitivity: int = 60) -> List[NervePingFinding]:
    """Detect periodic C2 beaconing using Inter-Arrival Time Coefficient of Variation (IAT CV)."""
    findings = []
    cv_threshold = 0.15 + (100 - sensitivity) * 0.003
    for flow in flows:
        if flow.iat_cv > 0 and flow.iat_cv <= cv_threshold:
            findings.append(NervePingFinding(
                module="C2 Beaconing",
                category="live_traffic",
                mitre_id="T1071.001",
                severity="high",
                confidence=round(min(0.99, 1.0 - flow.iat_cv), 2),
                title="Periodic C2 Beaconing Detected",
                description=f"Regular interval traffic from {flow.src_ip} to {flow.dst_ip}:{flow.dst_port} (IAT CV={flow.iat_cv:.3f}).",
                evidence={"src_ip": flow.src_ip, "dst_ip": flow.dst_ip, "iat_cv": flow.iat_cv},
            ))
    return findings


def detect_dga_domains(flows: List[NervePingFlow], sensitivity: int = 60) -> List[NervePingFinding]:
    """Detect Domain Generation Algorithm (DGA) domains using the trained ML model (with entropy fallback)."""
    findings = []
    prob_threshold = max(0.25, 0.90 - (sensitivity / 100.0) * 0.65)
    entropy_threshold = 3.6 - (sensitivity - 50) * 0.01

    for flow in flows:
        if not flow.domain:
            continue
        ent = _shannon_entropy(flow.domain.split(".")[0])
        if _DGA_MODEL is not None and extract_domain_features is not None:
            feats = extract_domain_features(flow.domain)
            prob = float(_DGA_MODEL.predict_proba([feats])[0][1])
            if prob >= prob_threshold:
                findings.append(NervePingFinding(
                    module="DGA Scorer",
                    category="live_traffic",
                    mitre_id="T1568.002",
                    severity="high" if prob >= 0.8 else "medium",
                    confidence=round(prob, 2),
                    title="ML-Detected DGA Domain",
                    description=f"Suspicious domain '{flow.domain}' (ML DGA prob={prob:.2f}, entropy={ent:.2f}).",
                    evidence={"domain": flow.domain, "ml_probability": round(prob, 3), "entropy": round(ent, 2)},
                ))
        elif ent >= entropy_threshold:
            findings.append(NervePingFinding(
                module="DGA Scorer",
                category="live_traffic",
                mitre_id="T1568.002",
                severity="medium",
                confidence=round(min(0.95, ent / 4.5), 2),
                title="High-Entropy DGA Domain",
                description=f"Suspicious domain '{flow.domain}' with entropy {ent:.2f}.",
                evidence={"domain": flow.domain, "entropy": round(ent, 2)},
            ))
    return findings


def detect_tls_anomalies(flows: List[NervePingFlow], sensitivity: int = 60) -> List[NervePingFinding]:
    """Inspect TLS JA3 fingerprints, TLS version, cipher, and SNI values."""
    known_bad_ja3 = {"e7d705a3286e19ea42f587b344ee6865", "6734f37431670b3ab4292b8f60f29984"}
    weak_versions = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
    findings = []
    for flow in flows:
        if flow.ja3 in known_bad_ja3:
            findings.append(NervePingFinding(
                module="TLS JA3 & SNI",
                category="pcap_forensics",
                mitre_id="T1573.002",
                severity="high",
                confidence=0.91,
                title="Suspicious TLS JA3 Fingerprint",
                description=f"Matched known threat JA3 {flow.ja3} on SNI '{flow.sni or 'unknown'}'.",
                evidence={"ja3": flow.ja3, "sni": flow.sni, "dst_ip": flow.dst_ip},
            ))
        elif flow.tls_version in weak_versions:
            findings.append(NervePingFinding(
                module="TLS JA3 & SNI",
                category="pcap_forensics",
                mitre_id="T1573.002",
                severity="medium",
                confidence=0.88,
                title="Deprecated TLS Protocol Version",
                description=f"Target negotiated weak TLS version {flow.tls_version} (cipher: {flow.tls_cipher or 'unknown'}).",
                evidence={"tls_version": flow.tls_version, "tls_cipher": flow.tls_cipher, "sni": flow.sni},
            ))
    return findings


def detect_ioc_matches(flows: List[NervePingFlow], sensitivity: int = 60) -> List[NervePingFinding]:
    """Check destination IPs and domains against NervePing local threat intelligence."""
    bad_ips = {"185.220.101.42", "45.155.205.91", "198.51.100.77"}
    findings = []
    for flow in flows:
        if flow.dst_ip in bad_ips:
            findings.append(NervePingFinding(
                module="IOC & MISP Lookup",
                category="pcap_forensics",
                mitre_id="T1048",
                severity="critical",
                confidence=0.96,
                title="Known Malicious IOC Match",
                description=f"Outbound connection to flagged IP {flow.dst_ip}:{flow.dst_port}.",
                evidence={"dst_ip": flow.dst_ip, "dst_port": flow.dst_port},
            ))
    return findings


def detect_http_ftp_streams(flows: List[NervePingFlow], sensitivity: int = 60) -> List[NervePingFinding]:
    """Flag unencrypted HTTP/FTP cleartext transfers and exposed banners."""
    findings = []
    for flow in flows:
        if flow.protocol.upper() in ("HTTP", "FTP") and flow.bytes_sent > 50000:
            findings.append(NervePingFinding(
                module="HTTP / FTP Extractor",
                category="pcap_forensics",
                mitre_id="T1071.001",
                severity="low",
                confidence=0.75,
                title=f"Large Cleartext {flow.protocol.upper()} Transfer",
                description=f"Transferred {flow.bytes_sent} bytes over {flow.protocol.upper()} to {flow.dst_ip}.",
                evidence={"protocol": flow.protocol, "bytes_sent": flow.bytes_sent},
            ))
        if flow.http_status:
            findings.append(NervePingFinding(
                module="HTTP / FTP Extractor",
                category="pcap_forensics",
                mitre_id="T1071.001",
                severity="low",
                confidence=0.82,
                title="Cleartext HTTP Service Responded",
                description=f"HTTP HEAD returned {flow.http_status} (Server: {flow.http_server or 'undisclosed'}).",
                evidence={"http_status": flow.http_status, "http_server": flow.http_server},
            ))
        if flow.ftp_banner:
            findings.append(NervePingFinding(
                module="HTTP / FTP Extractor",
                category="pcap_forensics",
                mitre_id="T1071.001",
                severity="medium",
                confidence=0.85,
                title="Cleartext FTP Banner Exposed",
                description=f"FTP banner observed: {flow.ftp_banner[:120]}",
                evidence={"ftp_banner": flow.ftp_banner},
            ))
    return findings


def detect_ot_ics_attacks(flows: List[NervePingFlow], sensitivity: int = 60) -> List[NervePingFinding]:
    """Detect unauthorized Modbus (502) or DNP3 (20000) industrial control traffic."""
    findings = []
    for flow in flows:
        if flow.dst_port in (502, 20000):
            proto = "Modbus" if flow.dst_port == 502 else "DNP3"
            findings.append(NervePingFinding(
                module="OT / ICS Attacks",
                category="live_traffic",
                mitre_id="T0855",
                severity="critical",
                confidence=0.89,
                title=f"Unauthorized {proto} Command Traffic",
                description=f"Detected {proto} traffic from {flow.src_ip} to {flow.dst_ip}:{flow.dst_port}.",
                evidence={"protocol": proto, "dst_port": flow.dst_port},
            ))
    return findings


DETECTOR_REGISTRY = {
    "C2 Beaconing": detect_c2_beaconing,
    "DGA Scorer": detect_dga_domains,
    "TLS JA3 & SNI": detect_tls_anomalies,
    "IOC & MISP Lookup": detect_ioc_matches,
    "HTTP / FTP Extractor": detect_http_ftp_streams,
    "OT / ICS Attacks": detect_ot_ics_attacks,
}
