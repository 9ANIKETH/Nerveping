# NervePing

[![Live Demo](https://img.shields.io/badge/Live%20Demo-nerveping.workers.dev-ff8a1f?style=for-the-badge&logo=cloudflare&logoColor=white)](https://nerveping.deyaniketh320.workers.dev/)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.9.1-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)
![joblib](https://img.shields.io/badge/joblib-1.6.0-4B8BBE?style=for-the-badge)
![JavaScript](https://img.shields.io/badge/JavaScript-ES6%2B-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![HTML5](https://img.shields.io/badge/HTML5-CSS3-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v15-red?style=for-the-badge)

**NervePing** is a real-time, multithreaded network-forensics and target reconnaissance dashboard powered by **Machine Learning (RandomForest DGA Classifier)** and **live protocol probing** (TLS 1.3/ALPN, HTTP/FTP banners, Modbus TCP, DoT, and IAT CV beaconing).

---

## Dashboard Preview

![NervePing Dashboard](nerveping.png)

### Live Walkthrough

| Target Scan & Telemetry | Live 1s Monitoring & Detectors | Threat Report & PDF Export |
| :---: | :---: | :---: |
| ![Part 1](assets/demo_part1.gif) | ![Part 2](assets/demo_part2.gif) | ![Part 3](assets/demo_part3.gif) |

---

## Key Features

- **1-Second Live Scan Mode:** Continuously probes the target every 1 second with non-overlapping async requests, updating latency graphs, MITRE coverage, and threat reports in real time.
- **ML-Powered DGA Detection:** Uses a trained `RandomForestClassifier` (`scikit-learn`) on lexical & Shannon entropy features, dynamically tuned via the **ML Anomaly Sensitivity** slider (`0–100%`).
- **Multithreaded Network Probing:** Concurrent `ThreadPoolExecutor` pipelines for port scanning, TLS/ALPN handshake inspection, HTTP/FTP banner extraction, Modbus TCP read-only probing, and RTT `IAT CV` calculation.
- **2026 Protocol Telemetry:** Supports Dual-Stack (`IPv4`/`IPv6`), `TLS 1.3` + `ALPN` (`h2`, `http/1.1`), `DoT` (port `853`), and `HTTPS-Alt` (`8443`).
- **One-Click PDF Threat Report:** Export a clean, print-ready SOC assessment report directly from the dashboard.
- **Docker Ready:** Single-command containerized deployment with automatic ML model training during build.

---

## How Each Tool Works (Simple Guide)

When you type a website or IP address and click **Scan target**, NervePing runs 6 security checks in parallel. Here is what each one does in plain English:

1. **C2 Beaconing (Heartbeat Check):**
   - *What it does:* Checks if the server responds at suspiciously exact, repetitive intervals (like a hidden malware "heartbeat" calling home).
   - *How it works:* Sends quick, repeated connection pings and measures the timing variation (`IAT CV`).
2. **TLS JA3 & SNI (Encryption & Certificate Check):**
   - *What it does:* Checks if the website's HTTPS encryption is modern and safe, or using outdated/weak security.
   - *How it works:* Connects to port `443` and inspects the TLS version (e.g., `TLS 1.3`), cipher suite, and server name (`SNI`).
3. **DGA Scorer (AI Fake-Domain Detector):**
   - *What it does:* Spots randomly generated, gibberish domain names often used by malware (e.g., `xk7q9z2m4p.com`).
   - *How it works:* Uses a trained **Machine Learning** model (`RandomForest`) to score how random or natural the domain name looks.
4. **IOC & MISP Lookup (Known Threat Check):**
   - *What it does:* Checks whether the target's IP address is already on a list of known malicious servers.
   - *How it works:* Compares the resolved IP against NervePing's threat intelligence list.
5. **HTTP / FTP Extractor (Unencrypted Service Check):**
   - *What it does:* Finds open web (`HTTP`) or file-transfer (`FTP`) services that send data without encryption.
   - *How it works:* Sends a lightweight `HEAD` request on port `80`/`8080` or reads the welcome banner on port `21`.
6. **OT / ICS Attacks (Industrial Equipment Check):**
   - *What it does:* Detects if sensitive factory or industrial control ports (`Modbus` / `DNP3`) are accidentally exposed to the internet.
   - *How it works:* Safely checks ports `502` and `20000` with a read-only probe.

---

## Tech Stack & Libraries

| Layer | Technology / Library | Version | Purpose |
| --- | --- | --- | --- |
| **Backend & Server** | Python (`http.server.ThreadingHTTPServer`, `threading`) | `3.11+` | Multithreaded HTTP server & thread-safe state |
| **Networking & Probing** | `socket`, `ssl`, `http.client`, `urllib.parse`, `ipaddress`, `concurrent.futures` | `Stdlib (3.11+)` | DNS resolution, TCP/Modbus/FTP/HTTP/TLS 1.3 & ALPN probes, dual-stack IP |
| **Machine Learning** | `scikit-learn` (`RandomForestClassifier`) | `1.9.1` | DGA domain classification |
| **Model Serialization** | `joblib` | `1.6.0` | Saving & loading `dga_model.joblib` |
| **Frontend** | HTML5, CSS3, Vanilla JavaScript (ES6+) | `Modern` | Single-file reactive dashboard, SVG charts, Canvas hex-flow animation, PDF export |
| **Containerization** | Docker (`python:3.11-slim`) | `Latest` | Portable deployment |

---

## Quick Start

### Option 1: Local Python
```powershell
pip install -r requirements.txt
python python/train_models.py
python server.py
```
Live Deployment: **<https://nerveping.deyaniketh320.workers.dev/>**

### Option 2: Docker
```powershell
docker build -t nerveping .
docker run -p 8080:8080 nerveping
```

---

## Project Structure

```text
NervePing/
├── index.html                    # Single-page SOC dashboard (UI + Live Scan + PDF Export)
├── favicon.svg                   # Application icon
├── server.py                     # ThreadingHTTPServer & JSON API
├── Dockerfile                    # Container build & startup
├── requirements.txt              # Python ML dependencies
├── .dockerignore                 # Docker build exclusions
└── python/
    ├── nerveping_models.py       # Flow, Finding, and Report dataclasses
    ├── nerveping_detectors.py    # 6 MITRE-mapped detectors + ML inference
    ├── nerveping_engine.py       # Multithreaded scanner & protocol probes
    ├── train_models.py           # RandomForest DGA model trainer
    └── models/
        └── dga_model.joblib      # Trained DGA classifier
```

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` / `POST` | `/api/scan` | Resolve & multithread-probe a target host/IP |
| `GET` | `/api/status` | Get current ML sensitivity & detector states |
| `POST` | `/api/toggle` | Toggle a detector module on/off (`{"index": 0}`) |
| `POST` | `/api/sensitivity` | Set ML sensitivity (`{"value": 60}`) |
| `GET` / `POST` | `/api/analyze` | Run all detectors on built-in sample flows |
