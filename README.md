<h1 align="center">Vulnix</h1>

<p align="center">
  <b>Autonomous AI-powered web &amp; system security testing platform powered by Google Gemini.</b><br>
  Built for low-cost free-tier operation with live browser viewing, zero-token OCR, cross-flow memory, and reliable local search.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License">
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker" alt="Docker">
  <img src="https://img.shields.io/badge/LLM-Google%20Gemini-4285F4?logo=google" alt="Gemini">
</p>

---

## 📖 Overview

**Vulnix** is a customized fork powered by **Google Gemini** that adds hang/timeout protection, an on-demand Live Browser tab, pre-installed Playwright + zero-token Tesseract OCR, 25+ web/API security tools, cross-flow `pgvector` + Lessons Learned memory, and self-hosted SearXNG web search.

This fork aims to make PentAGI easier to deploy while reducing API costs and maintaining the autonomous penetration testing workflow.

This repository is intended for:

- 🔐 Security Researchers
- 🛡️ Penetration Testers
- 🏆 Bug Bounty Hunters
- 🎓 Students learning AI-assisted security testing

---

## ✨ Features

- 🤖 Google Gemini Integration
- 💰 Lower API Costs
- 🐳 Docker Ready
- 🌐 Browser Automation
- 🔍 Automated Reconnaissance
- 📂 Directory Enumeration
- 🛡️ Web Vulnerability Assessment
- 📄 Automatic Report Generation
- ⚡ Multi-Agent Architecture

---

## 🔧 What's Changed

Compared to the original PentAGI:

- ✅ **Google Gemini as default provider** (`gemini-3.1-flash-lite` free-tier friendly)
- ✅ **Client-side rate limiter** (`GEMINI_RATE_LIMIT_RPM=13`, staying safely under the 15 RPM free-tier cap)
- ✅ **Hang, timeout & crash protections** — 60s HTTP timeout + 30s response-header/idle timeout on Gemini requests, 180s default terminal timeout, loop detector enabled, fast-fail on cancellations / daily quota exhaustion, skipping unnecessary tool-call ID probing on startup, resilient `subtask_patch` nested-JSON parsing, fallback task titles on transient errors, and non-fatal local-truncated fallback summaries (skips LLM for `≤ 6 KB` outputs, caps LLM input to `24 KB`)
- ✅ **Multi-model & fallback support** — external `GEMINI_CONFIG_PATH` override (no rebuild required), `GEMINI_FALLBACK_MODEL` on 429/5xx/timeouts (fixing `WithModel` override precedence), plus cross-provider `FallbackProvider`
- ✅ **On-Demand Live Browser Tab (0 MB RAM when idle)** — `Xvfb` + `fluxbox` + `x11vnc` + `noVNC` (`:6080`) + low-RAM Chromium with CDP (`:9222`), proxied securely through `/api/v1/flows/:flowID/browser/*` right next to **Terminal**
- ✅ **Pre-installed Playwright, Zero-Token OCR & 25+ Web Pentest Tools** (`Dockerfile.pentest-web`) — Playwright + Chromium, `tesseract-ocr` (`ocr-read`), `web-browser`, `web-recon`, `web-tls-check` (`whatweb` + `testssl.sh` + `nikto`), `web-api-audit` (`gau` + `waybackurls` + `trufflehog` + `kiterunner` + `schemathesis`), `gowitness`, `auth-diff`, `tech-fuzz`, `web-probes`, plus `Init: true` zombie reaping and default `2 GiB RAM / 2 vCPU` worker caps
- ✅ **Cross-Flow Memory & Reliable Web Search** — `pgvector` powered by `gemini-embedding-001` (no OpenAI key required), zero-token cross-flow **Lessons Learned** store (`lessons.json` with secret redaction + top-5 injection), and self-hosted **SearXNG** container (`256 MB` RAM) replacing blocked DuckDuckGo
- ✅ **Structured evidence store & auto-capture** (`backend/pkg/evidence/`) — zero-token parsing of `nmap`, `naabu`, `httpx -json`, `nuclei`, `dalfox`, `auth-diff`, `tech-fuzz`, `web-probes`, `testssl.sh`, `trufflehog`, and `nikto`, plus `record_finding` tool and Markdown report generation
- ✅ **Scope guardrails** (`SCOPE_ALLOWED_TARGETS` / `SCOPE_BLOCKED_TARGETS`)
- ✅ **SecOps Triage Dashboard & Assessment API** (`/api/v1/flows/:flowID/assessment/`)
- ✅ **Antigravity Operator CLI & MCP Server** (`scripts/pentagi_operator.py`, `scripts/pentagi_mcp.py`) with approval gates for flow creation
- ✅ **Renamed Compose containers** (`vulnix`, `vulnix-db`, `vulnix-pgexporter`, `vulnix-scraper`, `vulnix-searxng`) and hardened overlay (`docker-compose.hardened.yml`)

See [`QUOTA_REDUCTION_CHANGES.md`](QUOTA_REDUCTION_CHANGES.md), [`scripts/README_OPERATOR.md`](scripts/README_OPERATOR.md), and [`scripts/README_WEB_IMAGE.md`](scripts/README_WEB_IMAGE.md) for details.

---

## 📦 Requirements

- Docker Desktop
- Docker Compose
- Google Gemini API Key

---

## ⚙️ Installation

### Clone the repository

```bash
git clone https://github.com/Whoisakshit/PentAgi-Gemini.git
cd PentAgi-Gemini
```

### Configure environment

```bash
cp .env.example .env
```

Edit `.env` (see [`.env.example`](.env.example) for all options):

```env
GEMINI_API_KEY=YOUR_GEMINI_API_KEY
GEMINI_SERVER_URL=https://generativelanguage.googleapis.com
GEMINI_RATE_LIMIT_RPM=13

# Recommended free-tier anti-hang & loop limits
HTTP_CLIENT_TIMEOUT=60
TERMINAL_TOOL_TIMEOUT=180
EXECUTION_MONITOR_ENABLED=true
EXECUTION_MONITOR_SAME_TOOL_LIMIT=3
EXECUTION_MONITOR_TOTAL_TOOL_LIMIT=6
MAX_GENERAL_AGENT_TOOL_CALLS=30
MAX_LIMITED_AGENT_TOOL_CALLS=8
AGENT_PLANNING_STEP_ENABLED=false

# Optional: custom web pentest worker image (after building Dockerfile.pentest-web)
DOCKER_DEFAULT_IMAGE_FOR_PENTEST=vulnix-kali-web:local
```

### Optional: Build the custom web pentest image

```bash
docker build -f Dockerfile.pentest-web -t vulnix-kali-web:local .
```

### Build & start PentAGI

```bash
docker compose up -d --build
```

For the hardened Compose overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose.hardened.yml up -d
```

### Open the Web Interface

```
https://localhost:8443
```

---

## 🧠 Example Tasks

PentAGI can assist with authorized security assessments such as:

- Reconnaissance
- Directory Enumeration
- SQL Injection Testing
- Cross-Site Scripting (XSS)
- Insecure Direct Object Reference (IDOR)
- JWT Analysis
- Server-Side Request Forgery (SSRF)
- Cross-Site Request Forgery (CSRF)
- Automated Report Generation

---

## 📂 Project Structure

```text
backend/
frontend/
scripts/
examples/
build/
.github/
docker-compose.yml
```

---

## ⚠️ Disclaimer

This project is intended **only** for:

- Authorized Penetration Testing
- Security Research
- Educational Purposes
- Capture The Flag (CTF) Environments
- Vulnerability Assessments Performed With Permission

**Do NOT use this software against systems you do not own or have explicit authorization to test.**

---

## 🙏 Credits

Original Project:

**PentAGI**

https://github.com/vxcontrol/pentagi

This repository contains modifications for **Google Gemini integration** and setup improvements.

---

## 📜 License

MIT License

---

## ⭐ Support

If you found this project useful, please consider giving it a ⭐ on GitHub.
