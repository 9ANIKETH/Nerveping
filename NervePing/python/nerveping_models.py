"""
NervePing Data Models
Clean, lightweight data structures for network flows, findings, and analysis reports.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any


@dataclass
class NervePingFlow:
    """Represents a single network flow analyzed by NervePing."""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    bytes_sent: int = 0
    packets: int = 0
    sni: str = ""
    ja3: str = ""
    domain: str = ""
    iat_cv: float = 0.0  # Inter-arrival time coefficient of variation
    tls_version: str = ""
    tls_cipher: str = ""
    tls_cert_subject: str = ""
    http_status: int = 0
    http_server: str = ""
    ftp_banner: str = ""
    ot_banner: str = ""


@dataclass
class NervePingFinding:
    """Represents a security finding detected by a NervePing module."""
    module: str
    category: str          # "live_traffic" or "pcap_forensics"
    mitre_id: str          # e.g., "T1071.001"
    severity: str          # "low", "medium", "high", "critical"
    confidence: float      # 0.0 to 1.0
    title: str
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NervePingReport:
    """Aggregated analysis report returned by the NervePing Engine."""
    status: str
    source: str
    flows_analyzed: int
    findings_count: int
    mitre_techniques: List[str]
    findings: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
