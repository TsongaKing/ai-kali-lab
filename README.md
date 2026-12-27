# AI-Powered Security Lab - MCP + Docker + Ubuntu
![CI - Security Lab](https://github.com/TsongaKing/ai-kali-lab/actions/workflows/ci.yml/badge.svg)

A professional, containerised security lab that connects Claude AI to real security tools via the Model Context Protocol (MCP). Built for ethical hacking practice, DevSecOps learning, and security automation research.

## Architecture

AI Assistant (Claude Desktop)
     |
     MCP via docker exec
     |
MCP Server (Ubuntu 24.04)
     |-- nmap        - network and port scanning
     |-- nikto       - web vulnerability scanning
     |-- dirb        - directory enumeration
     |-- sqlmap      - SQL injection detection
     |-- whatweb     - web technology fingerprinting
     |-- wafw00f     - WAF detection
     |-- hydra       - password brute forcing
     |
     isolated lab-network
     |
     DVWA (PHP 8.5 + Apache 2.4.67) - legal practice target
     MariaDB 10                      - database backend

## Features

- 7 security tools accessible directly from Claude Desktop via MCP
- Safety controls - target whitelisting, all scans restricted to approved hosts only
- Audit logging - every tool call logged with timestamps to lab.log
- Docker isolation - all containers run on an isolated bridge network
- Capability restrictions - cap_drop ALL with only NET_RAW and NET_ADMIN added back
- DVWA - Damn Vulnerable Web Application for legal hands-on practice
- Security hardening applied to DVWA: security headers, version disclosure removed, HttpOnly cookies

## Prerequisites

- Docker Desktop
- Claude Desktop

## Quick Start

### 1. Clone the repository

git clone https://github.com/TsongaKing/ai-kali-lab.git
cd ai-kali-lab

### 2. Build and start all containers

docker-compose up --build -d

This starts three containers:
- ai-kali-lab-mcp-server-1 - security tools on port 8000
- ai-kali-lab-dvwa-1 - DVWA on port 8080
- ai-kali-lab-db-1 - MariaDB database

### 3. Set up DVWA

1. Go to http://localhost:8080
2. Log in with admin / password
3. Click Create / Reset Database
4. Log in again

### 4. Connect to Claude Desktop

Edit your Claude Desktop config (Settings - Developer - Edit Config):

{
  "mcpServers": {
    "kali-lab": {
      "command": "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe",
      "args": ["exec", "-i", "ai-kali-lab-mcp-server-1", "bash", "/app/run_mcp.sh"]
    }
  }
}

### 5. Restart Claude Desktop

kali-lab will show as running under Settings - Developer. You can now ask Claude to run security scans directly from chat.

## Available Tools

All parameters after `target` are optional. `target` may be a bare host
(e.g. `dvwa`) or an `http://` URL; it must resolve to an approved target.

| Tool | Signature | Description |
|------|-----------|-------------|
| nmap_scan | `(target, port=None)` | Network/port scan. With `port`, probes that one port (`-p`); otherwise a fast scan (`-F`) |
| nikto_scan | `(target, port=None)` | Web server vulnerability scan |
| dirb_scan | `(target, port=None, path='')` | Directory/file enumeration under an optional base `path` |
| sqlmap_scan | `(target, port=None, path='', cookie='')` | SQL injection test. Pass `path` with the query string (e.g. `/vulnerabilities/sqli/?id=1&Submit=Submit`) and a `cookie` (e.g. `PHPSESSID=...; security=low`) for authenticated pages |
| whatweb_scan | `(target, port=None, path='')` | Web technology fingerprinting |
| wafw00f_scan | `(target, port=None)` | WAF detection |
| hydra_bruteforce | `(target, service, port=None, username='', userlist=False)` | Credential test against `ssh`, `ftp` or `http-get`. Uses the repo's lab wordlists; set `username` for a single login, or `userlist=True` to try `wordlists/usernames.txt`. Stops on the first valid pair |

Each tool returns a structured block: the exact command run, `exit_code`,
`timed_out`, `duration_s`, and the separated `stdout` / `stderr`.

### Wordlists

`hydra_bruteforce` reads small lab lists shipped in the image:

- `wordlists/usernames.txt`
- `wordlists/passwords.txt`

## Approved Targets

All tools are restricted to this whitelist only (in `ALLOWED_TARGETS`). Prefer
docker-compose service names, which are resolved by Docker DNS on the lab
network and do not change when containers restart:

- scanme.nmap.org (Nmap official test server)
- localhost / 127.0.0.1
- dvwa (DVWA container), db (MariaDB), mcp-server
- 172.18.0.3, 192.168.68.109 (legacy IPs)

To add your own lab target, add its hostname or IP to ALLOWED_TARGETS in
mcp_server.py, then rebuild so the change is baked into the image:

docker-compose up --build -d

## Project Structure

- Dockerfile              - Ubuntu 24.04 + all security tools
- docker-compose.yml      - MCP server + DVWA + MariaDB
- mcp_server.py           - MCP server with 7 tools and safety controls
- server.py               - FastAPI HTTP server
- run_mcp.sh              - Bash wrapper for MCP stdio transport
- requirements.txt        - Python dependencies
- README.md

## Security Controls

| Control | Implementation |
|---------|----------------|
| Target whitelisting | All tools validate against ALLOWED_TARGETS |
| Audit logging | Every tool call logged with timestamp |
| Network isolation | Containers on isolated lab-network bridge |
| Capability dropping | cap_drop ALL - only NET_RAW and NET_ADMIN added |
| No arbitrary shell | Only predefined tool functions exposed |

## DVWA Security Hardening Applied

| Finding | Fix |
|---------|-----|
| Missing X-Frame-Options | Header always set X-Frame-Options DENY |
| Missing X-Content-Type-Options | Header always set X-Content-Type-Options nosniff |
| Server version disclosure | ServerTokens Prod + ServerSignature Off |
| PHP version disclosure | Header unset X-Powered-By |
| HttpOnly cookies missing | session.cookie_httponly = 1 |
| ETag inode leakage | FileETag None |

## Useful Commands

Start everything:        docker-compose up -d
Stop everything:         docker-compose down
Rebuild after changes:   docker-compose up --build -d
View audit logs:         docker exec ai-kali-lab-mcp-server-1 cat /app/lab.log
Get DVWA IP:             docker inspect ai-kali-lab-dvwa-1 | grep IPAddress

## Tech Stack

Docker, Docker Compose, Ubuntu 24.04, Python, FastMCP, FastAPI, Uvicorn,
nmap, nikto, dirb, sqlmap, hydra, whatweb, wafw00f, DVWA, MariaDB, Claude Desktop

## Legal

This lab is for educational purposes only.
Only scan systems you own or have explicit written permission to test.
Unauthorized scanning is illegal in most jurisdictions.

Built by @TsongaKing
