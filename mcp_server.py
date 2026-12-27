from mcp.server.fastmcp import FastMCP
import asyncio
import logging
import os
import re
import time
import urllib.parse
from typing import Optional

logging.basicConfig(
    filename='/app/lab.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# Hostnames / IPs that may be scanned. Prefer docker-compose service names
# (resolved by Docker DNS on lab-network) over container IPs, which change.
ALLOWED_TARGETS = [
    'scanme.nmap.org',
    'localhost',
    '127.0.0.1',
    'dvwa',
    'db',
    'mcp-server',
    '172.18.0.3',
    '192.168.68.109',
]

# Wordlists shipped with the repo (copied to /app via the Dockerfile).
WORDLIST_DIR = os.path.join(os.path.dirname(__file__), 'wordlists')
DEFAULT_USERLIST = os.path.join(WORDLIST_DIR, 'usernames.txt')
DEFAULT_PASSLIST = os.path.join(WORDLIST_DIR, 'passwords.txt')

# Limit how many scans run at once so heavy tools can't starve the container.
_SCAN_SEMAPHORE = asyncio.Semaphore(3)

# Host token: letters, digits, dot, hyphen only (no slashes/colons).
_HOST_RE = re.compile(r'^[A-Za-z0-9.\-]+$')
# Path/query: RFC 3986 characters only, no whitespace or shell metacharacters.
_PATH_RE = re.compile(r"^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]*$")

mcp = FastMCP('kali-lab')


class ValidationError(Exception):
    pass


def _parse_host(target):
    """Extract a hostname from a bare host or a URL and allow-list it."""
    parsed = urllib.parse.urlparse(
        target if target.startswith('http') else f'http://{target}'
    )
    host = parsed.hostname
    if not host or not _HOST_RE.match(host) or host not in ALLOWED_TARGETS:
        raise ValidationError(f'Target not allowed: {target!r}')
    return host


def _check_port(port):
    if port is None:
        return None
    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValidationError(f'Invalid port: {port!r}')
    return port


def _check_path(path):
    if not path:
        return ''
    if not _PATH_RE.match(path):
        raise ValidationError(f'Invalid path/query: {path!r}')
    return path if path.startswith('/') else '/' + path


def _build_url(target, port=None, path=''):
    """Validate target/port/path and assemble an http URL."""
    host = _parse_host(target)
    port = _check_port(port)
    path = _check_path(path)
    netloc = f'{host}:{port}' if port else host
    return host, f'http://{netloc}{path}'


def _format(tool, cmd, result):
    """Render a structured, machine- and human-readable result block."""
    lines = [
        f'=== {tool} ===',
        f'command: {" ".join(cmd)}',
        f'exit_code: {result["exit_code"]}',
        f'timed_out: {result["timed_out"]}',
        f'duration_s: {result["duration"]}',
        '--- stdout ---',
        result['stdout'].rstrip() or '(empty)',
    ]
    if result['stderr'].strip():
        lines += ['--- stderr ---', result['stderr'].rstrip()]
    return '\n'.join(lines)


async def run_command(cmd, timeout=120):
    """Run a command, capturing exit code, stdout, stderr and duration."""
    async with _SCAN_SEMAPHORE:
        start = time.monotonic()
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.DEVNULL,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
            return {
                'exit_code': proc.returncode,
                'stdout': stdout.decode(errors='replace'),
                'stderr': stderr.decode(errors='replace'),
                'timed_out': False,
                'duration': round(time.monotonic() - start, 1),
            }
        except asyncio.TimeoutError:
            if proc:
                proc.kill()
                await proc.wait()
            return {
                'exit_code': None,
                'stdout': '',
                'stderr': f'Scan timed out after {timeout}s',
                'timed_out': True,
                'duration': round(time.monotonic() - start, 1),
            }
        except Exception as e:  # noqa: BLE001 - surface any launch error
            return {
                'exit_code': None,
                'stdout': '',
                'stderr': f'Error: {e}',
                'timed_out': False,
                'duration': round(time.monotonic() - start, 1),
            }


@mcp.tool()
async def nmap_scan(target: str, port: Optional[int] = None) -> str:
    """Fast nmap scan of a target. Optional single port to probe."""
    try:
        host = _parse_host(target)
        port = _check_port(port)
    except ValidationError as e:
        return f'Error: {e}'
    cmd = ['nmap', '--open', '-T4', '--max-retries', '1',
           '--host-timeout', '60s']
    cmd += ['-p', str(port)] if port else ['-F']
    cmd += ['--', host]
    logging.info(f'nmap started on: {host} port={port}')
    result = await run_command(cmd, timeout=120)
    logging.info(f'nmap completed on: {host} exit={result["exit_code"]}')
    return _format('nmap', cmd, result)


@mcp.tool()
async def nikto_scan(target: str, port: Optional[int] = None) -> str:
    """Nikto web server vulnerability scan."""
    try:
        host, url = _build_url(target, port)
    except ValidationError as e:
        return f'Error: {e}'
    cmd = ['nikto', '-h', url, '-maxtime', '90']
    logging.info(f'nikto started on: {url}')
    result = await run_command(cmd, timeout=150)
    logging.info(f'nikto completed on: {url} exit={result["exit_code"]}')
    return _format('nikto', cmd, result)


@mcp.tool()
async def dirb_scan(target: str, port: Optional[int] = None,
                    path: str = '') -> str:
    """Dirb directory/file brute force against an optional base path."""
    try:
        host, url = _build_url(target, port, path)
    except ValidationError as e:
        return f'Error: {e}'
    cmd = ['dirb', url, '/usr/share/dirb/wordlists/common.txt', '-S', '-r']
    logging.info(f'dirb started on: {url}')
    result = await run_command(cmd, timeout=180)
    logging.info(f'dirb completed on: {url} exit={result["exit_code"]}')
    return _format('dirb', cmd, result)


@mcp.tool()
async def sqlmap_scan(target: str, port: Optional[int] = None, path: str = '',
                      cookie: str = '') -> str:
    """sqlmap injection test. Pass path with the query string to test,
    e.g. path='/vulnerabilities/sqli/?id=1&Submit=Submit', and a session
    cookie if the page needs auth (e.g. 'PHPSESSID=...; security=low')."""
    try:
        host, url = _build_url(target, port, path)
    except ValidationError as e:
        return f'Error: {e}'
    if cookie and not _PATH_RE.match(cookie.replace(' ', '')):
        return 'Error: invalid cookie value'
    cmd = ['sqlmap', '-u', url, '--batch', '--level', '1', '--risk', '1',
           '--timeout', '10', '--retries', '1']
    if cookie:
        cmd += ['--cookie', cookie]
    logging.info(f'sqlmap started on: {url}')
    result = await run_command(cmd, timeout=180)
    logging.info(f'sqlmap completed on: {url} exit={result["exit_code"]}')
    return _format('sqlmap', cmd, result)


@mcp.tool()
async def whatweb_scan(target: str, port: Optional[int] = None,
                       path: str = '') -> str:
    """WhatWeb technology fingerprinting."""
    try:
        host, url = _build_url(target, port, path)
    except ValidationError as e:
        return f'Error: {e}'
    cmd = ['whatweb', '--no-errors', '-a', '1', url]
    logging.info(f'whatweb started on: {url}')
    result = await run_command(cmd, timeout=90)
    logging.info(f'whatweb completed on: {url} exit={result["exit_code"]}')
    return _format('whatweb', cmd, result)


@mcp.tool()
async def wafw00f_scan(target: str, port: Optional[int] = None) -> str:
    """WAF detection with wafw00f."""
    try:
        host, url = _build_url(target, port)
    except ValidationError as e:
        return f'Error: {e}'
    cmd = ['wafw00f', url]
    logging.info(f'wafw00f started on: {url}')
    result = await run_command(cmd, timeout=90)
    logging.info(f'wafw00f completed on: {url} exit={result["exit_code"]}')
    return _format('wafw00f', cmd, result)


@mcp.tool()
async def hydra_bruteforce(target: str, service: str,
                           port: Optional[int] = None,
                           username: str = '', userlist: bool = False) -> str:
    """Hydra credential test against ssh, ftp or http-get.

    Uses the repo's lab wordlists. By default tries a small set of usernames
    (userlist=True) against the password list; pass username to fix a single
    login instead. Stops at the first valid pair (-f)."""
    try:
        host = _parse_host(target)
        port = _check_port(port)
    except ValidationError as e:
        return f'Error: {e}'
    allowed_services = ['ssh', 'ftp', 'http-get']
    if service not in allowed_services:
        return f'Error: Service {service} not allowed. Use: ssh, ftp, http-get'
    if username and not _HOST_RE.match(username):
        return f'Error: invalid username {username!r}'

    cmd = ['hydra']
    if username:
        cmd += ['-l', username]
    elif userlist and os.path.exists(DEFAULT_USERLIST):
        cmd += ['-L', DEFAULT_USERLIST]
    else:
        cmd += ['-l', 'admin']
    cmd += ['-P', DEFAULT_PASSLIST, '-t', '4', '-f', '-I']
    if port:
        cmd += ['-s', str(port)]
    cmd += [host, service]

    logging.info(f'hydra started on: {host}:{port} service: {service}')
    result = await run_command(cmd, timeout=120)
    logging.info(f'hydra completed on: {host} exit={result["exit_code"]}')
    return _format('hydra', cmd, result)


if __name__ == '__main__':
    mcp.run(transport='stdio')
