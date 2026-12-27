# PentAGI 2.0 Custom Full-Spectrum Web & System Pentest Worker Image

`Dockerfile.pentest-web` extends `vxcontrol/kali-linux:latest` using a fast multi-stage build with modern web, API, network, and post-exploitation tools, bug-hunter helpers, and zero-token evidence auto-capture.

## Included Tools
- **Web & API Recon**: `httpx`, `katana`, `nuclei`, `subfinder`, `dnsx`, `interactsh-client`
- **Fuzzing & Discovery**: `ffuf`, `feroxbuster`, `arjun`, `/usr/local/bin/tech-fuzz`
- **Auth, Logic & XSS**: `dalfox`, `jwt_tool`, `gitleaks`, `wafw00f`, `sqlmap`, `/usr/local/bin/auth-diff`, `/usr/local/bin/web-probes` (CORS, GraphQL, race conditions)
- **System, Network & Pivoting**: `naabu`, `nmap`, `impacket`, `chisel`, pre-cached `/opt/sys/linpeas.sh` & `/opt/sys/winPEASx64.exe`
- **Compound Pipeline**: `/usr/local/bin/web-recon <url> [depth]` (6-stage single-pass recon)

All outputs from `nmap`, `naabu`, `httpx -jsonl`, `nuclei`, `dalfox`, `auth-diff`, `tech-fuzz`, and `web-probes` are automatically parsed into PentAGI's **SecOps Triage** dashboard and `get_assessment_context` (`pkg/evidence/extractor.go`) with zero extra LLM calls.

## Build & Enable

```bat
docker build -f Dockerfile.pentest-web -t pentagi-kali-web:local .
```

Set in `.env`:
```env
DOCKER_DEFAULT_IMAGE_FOR_PENTEST=pentagi-kali-web:local
```

Rebuild & restart PentAGI:
```bat
docker compose up -d --build
```
