<h1 align="center">🚀 PentAGI-Gemini</h1>

<p align="center">
  <b>A modified fork of PentAGI powered by Google Gemini.</b><br>
  Autonomous AI-powered penetration testing with lower API costs and simplified setup.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License">
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker" alt="Docker">
  <img src="https://img.shields.io/badge/LLM-Google%20Gemini-4285F4?logo=google" alt="Gemini">
</p>

---

## 📖 Overview

**PentAGI-Gemini** is a customized version of the original **PentAGI** framework that replaces the default LLM provider with **Google Gemini**.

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

- ✅ Integrated Google Gemini as the default LLM
- ✅ Simplified environment configuration
- ✅ Updated model configuration
- ✅ Reduced dependency on external providers
- ✅ Lower API usage and operational cost
- ✅ Improved setup experience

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

Edit `.env`

```env
GOOGLE_API_KEY=YOUR_API_KEY
CAI_MODEL=gemini-2.5-flash
```

### Start PentAGI

```bash
docker compose up -d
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
