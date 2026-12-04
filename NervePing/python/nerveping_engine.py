"""
NervePing Core Engine
Coordinates flow ingestion, active module execution, and report generation.
"""

import http.client
import ipaddress
import re
import socket
import ssl
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

from nerveping_models import NervePingFlow, NervePingFinding, NervePingReport
from nerveping_detectors import DETECTOR_REGISTRY

# Ports inspected by the Target Network Scanner.
SCAN_PORTS: List[Tuple[int, str]] = [
    (21, "FTP"),
    (22, "SSH"),
    (53, "DNS"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (502, "Modbus"),
    (853, "DoT"),
    (3306, "MySQL"),
    (8080, "HTTP-Alt"),
    (8443, "HTTPS-Alt"),
    (20000, "DNP3"),
]

# Additional findings raised purely from an exposed service.
PORT_FINDINGS: Dict[int, Dict[str, str]] = {
    21: {
        "severity": "medium",
        "mitre_id": "T1048",
        "title": "Cleartext FTP Service Exposed",
        "description": "FTP is reachable and transmits credentials and data without encryption.",
    },
    22: {
        "severity": "low",
        "mitre_id": "T1021.004",
        "title": "Remote Shell Service Exposed",
        "description": "SSH is reachable from the network. Restrict access and enforce key-based authentication.",
    },
    53: {
        "severity": "low",
        "mitre_id": "T1071.004",
        "title": "DNS Service Exposed",
        "description": "A DNS service is reachable. Verify it is authoritative only and not an open resolver.",
    },
    80: {
        "severity": "low",
        "mitre_id": "T1071.001",
        "title": "Unencrypted HTTP Service Exposed",
        "description": "HTTP is reachable in cleartext; prefer HTTPS with a valid certificate.",
    },
    3306: {
        "severity": "high",
        "mitre_id": "T1190",
        "title": "Exposed Database Service (MySQL)",
        "description": "A database port is reachable from the network. Restrict it to trusted hosts.",
    },
    8080: {
        "severity": "low",
        "mitre_id": "T1071.001",
        "title": "Alternative HTTP Service Exposed",
        "description": "An alternate HTTP port is reachable in cleartext.",
    },
    502: {
        "severity": "high",
        "mitre_id": "T0855",
        "title": "Exposed Modbus Service",
        "description": "A Modbus TCP port is reachable from the network; restrict access to trusted control hosts.",
    },
    20000: {
        "severity": "high",
        "mitre_id": "T0855",
        "title": "Exposed DNP3 Service",
        "description": "A DNP3 port is reachable from the network; restrict access to trusted control hosts.",
    },
}

# Detectors that can be evaluated from host/port metadata alone. Packet-content
# detectors (TLS JA3, C2 timing, cleartext transfers) need real flow payloads and
# would produce misleading results against a bare port probe.
SCAN_DETECTORS = (
    "C2 Beaconing",
    "TLS JA3 & SNI",
    "DGA Scorer",
    "IOC & MISP Lookup",
    "HTTP / FTP Extractor",
    "OT / ICS Attacks",
)

_HOST_FORBIDDEN = re.compile(r"[\s/?#@\\]")


def _sample_nerveping_flows() -> List[NervePingFlow]:
    """Built-in sample flows for NervePing demonstration and testing."""
    return [
        NervePingFlow(
            src_ip="10.0.14.22",
            dst_ip="185.220.101.42",
            src_port=51422,
            dst_port=443,
            protocol="TLS",
            bytes_sent=12400,
            packets=48,
            sni="cdn-update-check.xyz",
            ja3="e7d705a3286e19ea42f587b344ee6865",
            iat_cv=0.04,
        ),
        NervePingFlow(
            src_ip="10.0.14.35",
            dst_ip="198.51.100.77",
            src_port=49811,
            dst_port=80,
            protocol="HTTP",
            bytes_sent=84200,
            packets=110,
            domain="xk9q2m7z4p1w8v.com",
            iat_cv=0.08,
        ),
        NervePingFlow(
            src_ip="10.0.20.5",
            dst_ip="10.0.99.10",
            src_port=60120,
            dst_port=502,
            protocol="TCP",
            bytes_sent=2048,
            packets=16,
        ),
    ]


def _normalize_target(target: str) -> str:
    """Turn user input such as 'https://example.com:443/x' into 'example.com'."""
    raw = (target or "").strip()
    if not raw:
        return ""
    # Accept bare IPv4/IPv6 literals (e.g. "::1") before URL parsing.
    try:
        return str(ipaddress.ip_address(raw.strip("[]")))
    except ValueError:
        pass
    if "://" not in raw:
        raw = "//" + raw.lstrip("/")
    try:
        parsed = urlsplit(raw)
        host = parsed.hostname or ""
    except ValueError:
        return ""
    host = host.strip().strip("[]").rstrip(".").lower()
    if not host or len(host) > 253 or _HOST_FORBIDDEN.search(host):
        return ""
    return host


def _resolve_host(host: str) -> Tuple[str, int]:
    """Resolve a hostname/IP and return (address, socket family)."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    # Prefer IPv4 for widest reachability, then fall back to IPv6.
    infos.sort(key=lambda item: item[0] != socket.AF_INET)
    family, _, _, _, sockaddr = infos[0]
    return sockaddr[0], family


def _probe_port(address: str, family: int, port: int, timeout: float = 0.6) -> bool:
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((address, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def _probe_iat_cv(address: str, family: int, port: int, samples: int = 3) -> float:
    """Measure TCP connect RTT coefficient of variation across repeated probes."""
    rtts = []
    for _ in range(samples):
        t0 = time.perf_counter()
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.4)
                if sock.connect_ex((address, port)) == 0:
                    rtts.append(time.perf_counter() - t0)
        except OSError:
            pass
    if len(rtts) < 2:
        return 0.0
    mean = statistics.mean(rtts)
    if mean <= 0:
        return 0.0
    return round(statistics.stdev(rtts) / mean, 4)


def _probe_tls(address: str, family: int, host: str, is_ip: bool) -> Dict[str, str]:
    """Perform a real TLS handshake on port 443 to inspect version, cipher, and SNI."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass
    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw_sock:
            raw_sock.settimeout(1.5)
            raw_sock.connect((address, 443))
            sni = "" if is_ip else host
            with ctx.wrap_socket(raw_sock, server_hostname=sni or None) as ssock:
                cipher = ssock.cipher()
                cert = ssock.getpeercert() or {}
                subj = ""
                for rdn in cert.get("subject", ()):
                    for k, v in rdn:
                        if k == "commonName":
                            subj = v
                return {
                    "sni": sni,
                    "tls_version": ssock.version() or "",
                    "tls_cipher": cipher[0] if cipher else "",
                    "tls_cert_subject": subj,
                    "alpn": ssock.selected_alpn_protocol() or "",
                }
    except OSError:
        return {}


def _probe_http(host: str, port: int) -> Dict[str, Any]:
    """Send a lightweight HTTP HEAD request to inspect status and Server header."""
    conn = None
    try:
        conn = http.client.HTTPConnection(host, port, timeout=1.5)
        conn.request("HEAD", "/", headers={"User-Agent": "NervePing/1.0"})
        resp = conn.getresponse()
        return {"http_status": resp.status, "http_server": resp.getheader("Server", "")}
    except Exception:
        return {}
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def _probe_ftp(address: str, family: int) -> str:
    """Read the FTP welcome banner on port 21."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.2)
            sock.connect((address, 21))
            data = sock.recv(256)
            return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _probe_modbus(address: str, family: int) -> str:
    """Send a safe read-only Modbus TCP Read Coils (FC 01) probe on port 502."""
    frame = b"\x00\x01\x00\x00\x00\x06\x01\x01\x00\x00\x00\x01"
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.2)
            sock.connect((address, 502))
            sock.sendall(frame)
            resp = sock.recv(64)
            if len(resp) >= 8 and resp[2:4] == b"\x00\x00":
                return f"Modbus TCP response ({len(resp)} bytes)"
    except OSError:
        pass
    return ""


def _enabled_module_names(active_modules) -> set:
    """Accept either ``['DGA Scorer', ...]`` or state dicts with an ``on`` flag."""
    if active_modules is None:
        return set(DETECTOR_REGISTRY)
    names = set()
    for item in active_modules:
        if isinstance(item, dict):
            if item.get("on") and item.get("name"):
                names.add(item["name"])
        elif isinstance(item, str) and item:
            names.add(item)
    return names


class NervePingEngine:
    """Main NervePing analysis engine."""

    def __init__(self, sensitivity: int = 60):
        self.sensitivity = max(0, min(100, int(sensitivity)))

    # ------------------------------------------------------------- analysis
    def analyze(self, active_modules: List[Dict[str, Any]] = None) -> NervePingReport:
        """Run all enabled detectors against the built-in sample capture."""
        flows = _sample_nerveping_flows()
        enabled_names = (
            {m.get("name") for m in active_modules if m.get("on")}
            if active_modules is not None
            else set(DETECTOR_REGISTRY.keys())
        )

        findings: List[NervePingFinding] = []
        for name, detector_fn in DETECTOR_REGISTRY.items():
            if name in enabled_names:
                findings.extend(detector_fn(flows, self.sensitivity))

        mitre_techniques = sorted({f.mitre_id for f in findings})
        return NervePingReport(
            status="ok",
            source="NervePing Unified Engine (built-in sample capture)",
            flows_analyzed=len(flows),
            findings_count=len(findings),
            mitre_techniques=mitre_techniques,
            findings=[f.to_dict() for f in findings],
        )

    # ---------------------------------------------------------------- scanner
    def scan_target(self, target: str, active_modules=None) -> Dict[str, Any]:
        """Resolve an IP/website and inspect common server ports."""
        host = _normalize_target(target)
        if not host:
            return {"status": "error", "error": "Enter a valid IP address or domain name"}

        enabled_names = _enabled_module_names(active_modules)

        start = time.time()
        try:
            resolved_ip, family = _resolve_host(host)
        except socket.gaierror:
            return {
                "status": "error",
                "target": host,
                "error": f"Could not resolve '{host}'. Check the address or your network connection.",
            }
        except OSError:
            return {
                "status": "error",
                "target": host,
                "error": f"Could not resolve '{host}'. Check the address or your network connection.",
            }

        with ThreadPoolExecutor(max_workers=len(SCAN_PORTS)) as pool:
            results = list(pool.map(
                lambda item: (item[0], item[1], _probe_port(resolved_ip, family, item[0])),
                SCAN_PORTS,
            ))

        open_ports = [
            {"port": port, "service": service, "state": "open"}
            for port, service, is_open in sorted(results)
            if is_open
        ]
        latency_ms = round((time.time() - start) * 1000, 1)

        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            pass
        open_port_nums = {p["port"] for p in open_ports}
        iat_cv = 0.0
        tls_info = {}
        http_info = {}
        ftp_banner = ""
        ot_banner = ""

        with ThreadPoolExecutor(max_workers=5) as probe_pool:
            fut_iat = probe_pool.submit(_probe_iat_cv, resolved_ip, family, open_ports[0]["port"]) if open_ports else None
            fut_tls = probe_pool.submit(_probe_tls, resolved_ip, family, host, is_ip) if 443 in open_port_nums else None
            http_port = 80 if 80 in open_port_nums else (8080 if 8080 in open_port_nums else None)
            fut_http = probe_pool.submit(_probe_http, host, http_port) if http_port else None
            fut_ftp = probe_pool.submit(_probe_ftp, resolved_ip, family) if 21 in open_port_nums else None
            fut_ot = probe_pool.submit(_probe_modbus, resolved_ip, family) if 502 in open_port_nums else None

            if fut_iat:
                iat_cv = fut_iat.result()
            if fut_tls:
                tls_info = fut_tls.result()
            if fut_http:
                http_info = fut_http.result()
            if fut_ftp:
                ftp_banner = fut_ftp.result()
            if fut_ot:
                ot_banner = fut_ot.result()

        findings: List[NervePingFinding] = []
        host_flow = NervePingFlow(
            src_ip="127.0.0.1",
            dst_ip=resolved_ip,
            src_port=50000,
            dst_port=open_ports[0]["port"] if open_ports else 0,
            protocol=open_ports[0]["service"] if open_ports else "TCP",
            domain="" if is_ip else host,
            iat_cv=iat_cv,
            sni=tls_info.get("sni", ""),
            tls_version=tls_info.get("tls_version", ""),
            tls_cipher=tls_info.get("tls_cipher", ""),
            tls_cert_subject=tls_info.get("tls_cert_subject", ""),
            http_status=http_info.get("http_status", 0),
            http_server=http_info.get("http_server", ""),
            ftp_banner=ftp_banner,
            ot_banner=ot_banner,
        )
        active_detectors = [
            DETECTOR_REGISTRY[name]
            for name in SCAN_DETECTORS
            if name in enabled_names and name in DETECTOR_REGISTRY
        ]
        if active_detectors:
            with ThreadPoolExecutor(max_workers=len(active_detectors)) as det_pool:
                for res in det_pool.map(lambda fn: fn([host_flow], self.sensitivity), active_detectors):
                    findings.extend(res)

        # Add service-exposure findings that the flow detectors do not cover.
        # Only when at least one detector module is enabled — with everything
        # switched off an empty findings list is the correct "nothing ran" result.
        existing = {(f.module, f.title, f.evidence.get("dst_port")) for f in findings}
        for p in open_ports if enabled_names else []:
            spec = PORT_FINDINGS.get(p["port"])
            if not spec:
                continue
            key = ("Service Exposure", spec["title"], p["port"])
            if key in existing:
                continue
            findings.append(NervePingFinding(
                module="Service Exposure",
                category="live_traffic",
                mitre_id=spec["mitre_id"],
                severity=spec["severity"],
                confidence=0.8,
                title=spec["title"],
                description=f"{spec['description']} ({host} port {p['port']}/{p['service']}).",
                evidence={"dst_ip": resolved_ip, "dst_port": p["port"], "service": p["service"]},
            ))

        ot_exposed = [p for p in open_ports if p["port"] in (502, 20000)]
        module_status = []
        for name in DETECTOR_REGISTRY:
            if name not in enabled_names:
                module_status.append({"name": name, "state": "off", "hits": 0})
            elif name == "OT / ICS Attacks":
                module_status.append({
                    "name": name,
                    "state": "hit" if ot_exposed else "clear",
                    "hits": len(ot_exposed),
                    "basis": "exposed_service" if ot_exposed else "no_flow_data",
                })
            elif name in SCAN_DETECTORS:
                hits = sum(1 for f in findings if f.module == name)
                module_status.append({"name": name, "state": "hit" if hits else "clear", "hits": hits})
            else:
                module_status.append({"name": name, "state": "no_data", "hits": 0})

        return {
            "status": "ok",
            "target": host,
            "resolved_ip": resolved_ip,
            "ip_family": "IPv6" if family == socket.AF_INET6 else "IPv4",
            "latency_ms": latency_ms,
            "ports_scanned": len(SCAN_PORTS),
            "open_ports": open_ports,
            "network_telemetry": {
                "tls_version": tls_info.get("tls_version", ""),
                "tls_cipher": tls_info.get("tls_cipher", ""),
                "alpn": tls_info.get("alpn", ""),
                "iat_cv": iat_cv,
                "http_server": http_info.get("http_server", ""),
            },
            "findings_count": len(findings),
            "findings": [f.to_dict() for f in findings],
            "module_status": module_status,
        }
