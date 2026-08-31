<p align="center">
  <img src="assets/logo.png" alt="ReconForge Logo" width="180">
</p>

<h1 align="center">ReconForge</h1>

<p align="center">
  <strong>Fast, Modular Web Reconnaissance & Attack Surface Discovery Framework</strong>
</p>

<p align="center">
  <a href="https://github.com/abdulsalam401/reconforge"><img src="https://img.shields.io/badge/version-0.2.0-cyan?style=for-the-badge&logo=git" alt="Version"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python Version"></a>
  <a href="https://salamcs.app"><img src="https://img.shields.io/badge/Author-Abdul%20Salam-purple?style=for-the-badge&logo=safari" alt="Author"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License"></a>
  <a href="https://tryhackme.com/p/Abdulsalam1133"><img src="https://img.shields.io/badge/TryHackMe-Ranked-red?style=for-the-badge&logo=tryhackme" alt="TryHackMe"></a>
</p>

---

## ⚡ Overview

**ReconForge** is a fast, modular reconnaissance and endpoint discovery tool built specifically for **bug bounty hunters**, **penetration testers**, and **security researchers**.

Unlike generic web crawlers, ReconForge focuses on uncovering high-value security attack surfaces by parsing HTML structures, inline/external JavaScript assets, API routes, parameter footprints, and REST/GraphQL patterns within target domains.

```
                  ┌─────────────────────────────────────┐
                  │          ReconForge CLI             │
                  └──────────────────┬──────────────────┘
                                     │
         ┌───────────────────────────┼───────────────────────────┐
         ▼                           ▼                           ▼
  [ Web Crawler ]           [ Asset Extractor ]          [ Output Engine ]
  • Depth Control           • Endpoints & APIs           • JSON Reports
  • Scope Boundaries        • JS & Inline Scripts        • CSV Spreadsheets
  • Async Threading         • Query Parameters           • TXT Summaries
```

---

## 🚀 Key Features (v0.2)

- 🎯 **Intelligent Scope Control**: Multi-threaded crawling that strictly adheres to base domain scope boundaries without wandering off to external third-party sites.
- 🔍 **Deep Endpoint & API Discovery**: Scans and identifies `/api/v1/`, `/graphql`, `/auth/`, `/oauth/`, and custom microservice endpoints.
- 📜 **JavaScript Beautification & Extraction**: Decodes and inspects minified JS files for hidden parameters and asynchronous fetch/axios routes.
- 📊 **Multi-Format Export**: Automatically outputs structured data in `.json`, `.csv`, and `.txt` files with timestamped reports.
- ⚡ **High Concurrency**: Multi-threaded request execution tuned for speed and reliability.
- 🛠️ **CLI Ready & Pipe-Friendly**: Built to integrate directly into automation pipelines (e.g. piping into `jq`, `httpx`, or custom fuzzers).

---

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/abdulsalam401/reconforge.git
cd ReconForge

# Install dependencies and package in editable mode
pip install -r requirements.txt
pip install -e .
```

---

## 💻 Usage & Examples

### 1. Basic Target Scan
```bash
reconforge -u https://example.com
```

### 2. Full Reconnaissance (Subdomains + Tech Fingerprinting)
```bash
reconforge -u https://example.com --subdomains --tech
```

### 3. Deep Crawl with Custom Threads & Output Directory
```bash
reconforge -u https://example.com -d 2 --threads 10 -o results/
```

### 4. JSON Output for Automation Pipelines
```bash
reconforge -u https://example.com --json | jq '.endpoints'
```

---

## 📋 CLI Reference Options

| Flag | Long Flag | Description | Default |
|---|---|---|---|
| `-u` | `--url` | Target URL to scan *(Required)* | - |
| `-d` | `--depth` | Crawl depth | `1` |
| `-o` | `--output` | Directory path to save results (`.json`, `.csv`, `.txt`) | `None` |
| `--subdomains` | `--subdomains` | Discover subdomains via Certificate Transparency & Probing | `False` |
| `--tech` | `--tech` | Fingerprint & detect web technologies / frameworks | `False` |
| `-t` | `--timeout` | HTTP request timeout in seconds | `10` |
| `--threads` | `--threads` | Number of concurrent worker threads | `5` |
| `--json` | `--json` | Output results in raw JSON format | `False` |
| `--quiet` | `--quiet` | Suppress progress output | `False` |

---

## 🖥️ Sample Output

```text
==================================================
  RECONFORGE v0.2.0
  Web Reconnaissance & Endpoint Discovery
==================================================

[+] Target: https://example.com
[+] Depth: 2
[+] Mode: Passive Discovery

[*] Phase 1: Crawling target...
    ├── Crawling [depth=0]: https://example.com
    ├── Crawling [depth=1]: https://example.com/login
    ├── Crawling [depth=1]: https://example.com/dashboard
    ✓ Discovered 18 URLs

[*] Phase 2: Extracting endpoints and resources...
    ├── Extracting from: https://example.com/assets/app.min.js
    ✓ Found 14 endpoints
    ✓ Found 5 API routes
    ✓ Found 6 JS files
    ✓ Found 9 parameters

[*] Phase 3: Analyzing results...

==================================================
  RECONFORGE RESULTS SUMMARY
==================================================
  Target:     https://example.com
  Timestamp:  2026-08-29T23:00:00

  📊 Statistics:
    ├── URLs ............. 18
    ├── Endpoints ........ 14
    ├── API Routes ....... 5
    ├── JavaScript Files . 6
    ├── Parameters ....... 9
    └── Unique Domains ... 1
==================================================

[+] Endpoints Found:
    • https://example.com/api/v1/auth/login
    • https://example.com/api/v1/users/profile
    • https://example.com/graphql
    • https://example.com/oauth/authorize
```

---

## 👤 Author & Connect

Developed by **Abdul Salam** — Cybersecurity Researcher & Ethical Hacker.

* 🌐 **Portfolio & Website**: [salamcs.app](https://salamcs.app)
* 🐙 **GitHub**: [@abdulsalam401](https://github.com/abdulsalam401)
* 💼 **LinkedIn**: [Abdul Salam](https://www.linkedin.com/in/abdul-salam-39467a274)
* 🚩 **TryHackMe**: [Abdulsalam1133](https://tryhackme.com/p/Abdulsalam1133)

---

## ⚠️ Disclaimer

> [!CAUTION]
> This tool is developed for **educational purposes, authorized security testing, and bug bounty programs only**. Do not use this tool against targets without proper authorization. The author accepts no liability for misuse or damage caused by this program.

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
