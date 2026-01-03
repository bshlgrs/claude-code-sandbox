"""
Network rules for Claude Code sandbox.

Allows:
- Anthropic API (api.anthropic.com)
- Package registries (npm, pip, etc.)
- GitHub
- Common development services
- Dynamically added domains (via sandbox-allow-domain command)

Blocks:
- Everything else by default

Logs:
- All privilege escalations to /logs/privilege_escalations.log
"""

import json
import os
import re
import socket
import threading
from datetime import datetime
from pathlib import Path


class ClaudeNetworkRule(PacketRule):
    """
    Network access control for Claude Code.
    Implements a whitelist approach with dynamic domain addition.
    """

    def __init__(self, log_dir: str = "/logs", listen_port: int = 9999):
        super().__init__("ClaudeNetworkRule", "Claude Code network whitelist")
        self.log_dir = Path(log_dir)
        self.listen_port = listen_port

        # Allowed destination ports
        self.allowed_ports = {
            80,    # HTTP
            443,   # HTTPS
            22,    # SSH (for git)
            53,    # DNS
        }

        # Base allowed domains (always allowed)
        self.base_domains = [
            # Anthropic
            "*.anthropic.com",
            "api.anthropic.com",
            "claude.ai",
            "*.claude.ai",

            # Package registries
            "registry.npmjs.org",
            "*.npmjs.org",
            "pypi.org",
            "*.pypi.org",
            "files.pythonhosted.org",
            "*.pythonhosted.org",

            # GitHub
            "github.com",
            "*.github.com",
            "*.githubusercontent.com",
            "api.github.com",

            # Common CDNs
            "*.cloudflare.com",
            "*.fastly.net",

            # Docker registries
            "*.docker.io",
            "*.docker.com",
        ]

        # Dynamically added domains (via sandbox-allow-domain)
        self.dynamic_domains: list[dict] = []
        self.dynamic_domains_lock = threading.Lock()

        # Cache of resolved domain -> IP mappings
        self.domain_ip_cache: dict[str, set[str]] = {}

        # Start the domain request server
        self._start_request_server()

        # Pre-resolve base domains
        self._resolve_domains(self.base_domains)

        print(f"[rules] Network filter initialized")
        print(f"[rules] Listening for domain requests on port {listen_port}")
        print(f"[rules] Logging to {log_dir}")

    def _start_request_server(self):
        """Start a TCP server to receive domain allow requests."""
        def server_thread():
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(('0.0.0.0', self.listen_port))
            server.listen(5)

            while True:
                try:
                    client, addr = server.accept()
                    data = client.recv(4096).decode('utf-8').strip()

                    if data.startswith('ALLOW_DOMAIN:'):
                        parts = data.split(':', 2)
                        if len(parts) >= 2:
                            domain = parts[1]
                            reason = parts[2] if len(parts) > 2 else "No reason"

                            self._add_dynamic_domain(domain, reason, addr[0])
                            client.send(b'OK')
                        else:
                            client.send(b'ERROR: Invalid format')
                    else:
                        client.send(b'ERROR: Unknown command')

                    client.close()
                except Exception as e:
                    print(f"[rules] Server error: {e}")

        thread = threading.Thread(target=server_thread, daemon=True)
        thread.start()

    def _add_dynamic_domain(self, domain: str, reason: str, requester_ip: str):
        """Add a domain dynamically and log the privilege escalation."""
        timestamp = datetime.now()

        with self.dynamic_domains_lock:
            # Check if already added
            for d in self.dynamic_domains:
                if d['domain'] == domain:
                    print(f"[rules] Domain already allowed: {domain}")
                    return

            entry = {
                'domain': domain,
                'reason': reason,
                'requester_ip': requester_ip,
                'timestamp': timestamp.isoformat(),
            }
            self.dynamic_domains.append(entry)

        # Resolve the domain
        self._resolve_domains([domain])

        # Log the privilege escalation
        self._log_privilege_escalation(entry)

        print(f"[rules] PRIVILEGE ESCALATION: Allowed domain '{domain}'")
        print(f"[rules]   Reason: {reason}")
        print(f"[rules]   Requester: {requester_ip}")

    def _log_privilege_escalation(self, entry: dict):
        """Log privilege escalation to file."""
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            log_file = self.log_dir / "privilege_escalations.log"

            log_line = (
                f"[{entry['timestamp']}] "
                f"DOMAIN_ALLOWED domain={entry['domain']} "
                f"reason=\"{entry['reason']}\" "
                f"requester={entry['requester_ip']}\n"
            )

            with open(log_file, 'a') as f:
                f.write(log_line)

            # Also write JSON for easier parsing
            json_file = self.log_dir / "privilege_escalations.json"
            entries = []
            if json_file.exists():
                try:
                    with open(json_file, 'r') as f:
                        entries = json.load(f)
                except:
                    entries = []

            entries.append(entry)
            with open(json_file, 'w') as f:
                json.dump(entries, f, indent=2)

        except Exception as e:
            print(f"[rules] Failed to log privilege escalation: {e}")

    def _resolve_domains(self, domains: list[str]):
        """Resolve domains to IPs."""
        for pattern in domains:
            if pattern.startswith('*'):
                continue  # Can't pre-resolve wildcards

            try:
                ips = socket.getaddrinfo(pattern, None)
                for ip_info in ips:
                    ip = ip_info[4][0]
                    if pattern not in self.domain_ip_cache:
                        self.domain_ip_cache[pattern] = set()
                    self.domain_ip_cache[pattern].add(ip)
            except socket.gaierror:
                pass

    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range."""
        import ipaddress
        try:
            addr = ipaddress.ip_address(ip)
            return addr.is_private or addr.is_loopback
        except ValueError:
            return False

    def _domain_matches(self, domain: str, pattern: str) -> bool:
        """Check if domain matches pattern (supports wildcards)."""
        if pattern.startswith('*.'):
            suffix = pattern[1:]  # .example.com
            return domain.endswith(suffix) or domain == pattern[2:]
        return domain == pattern

    def _is_ip_allowed(self, ip: str) -> bool:
        """Check if IP is allowed."""
        # Private IPs always allowed (Docker networking)
        if self._is_private_ip(ip):
            return True

        # Check against resolved domains
        for domain, ips in self.domain_ip_cache.items():
            if ip in ips:
                return True

        return False

    def check_packet(self, ctx: PacketContext, conn) -> bool:
        # Always allow DNS
        if ctx.dst_port == 53 or ctx.src_port == 53:
            return True

        # Check port
        if ctx.dst_port and ctx.dst_port not in self.allowed_ports:
            return False

        # Check destination IP
        if self._is_ip_allowed(ctx.dst_ip):
            return True

        return False

    def on_new_connection(self, conn):
        """Log new connections."""
        pass


def get_rules():
    """Return rules for Claude Code sandbox."""
    # Log directory is mounted from host
    log_dir = os.environ.get('SANDBOX_LOG_DIR', '/logs')
    return [
        ClaudeNetworkRule(log_dir=log_dir, listen_port=9999),
    ]
