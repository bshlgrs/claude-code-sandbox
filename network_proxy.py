#!/usr/bin/env python3
"""
Network Security Proxy

A transparent proxy that intercepts network connections and applies
custom access control rules - analogous to FUSE for filesystems.

Usage:
    python3 network_proxy.py --port 1080 --rules network_rules.py

The proxy supports:
- TCP connection filtering (allow/deny based on host, port, etc.)
- HTTP/HTTPS inspection (optional, for HTTP-level rules)
- Connection logging
- Custom rule plugins
"""
from __future__ import annotations

import argparse
import asyncio
import importlib.util
import re
import socket
import ssl
import struct
import sys
from dataclasses import dataclass
from typing import Callable, Optional
from datetime import datetime


@dataclass
class ConnectionContext:
    """Context passed to rules for each connection."""
    src_host: str
    src_port: int
    dst_host: str
    dst_port: int
    timestamp: datetime
    protocol: str  # 'tcp', 'udp'

    # For HTTP connections (populated after first request)
    http_method: Optional[str] = None
    http_path: Optional[str] = None
    http_host: Optional[str] = None

    # For tracking
    bytes_sent: int = 0
    bytes_received: int = 0


class NetworkRule:
    """Base class for network access control rules."""

    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description

    def check_connect(self, ctx: ConnectionContext) -> bool:
        """Return True if connection is allowed."""
        return True

    def check_send(self, ctx: ConnectionContext, data: bytes) -> tuple[bool, bytes]:
        """
        Check/modify outgoing data.
        Returns (allowed, possibly_modified_data).
        """
        return True, data

    def check_receive(self, ctx: ConnectionContext, data: bytes) -> tuple[bool, bytes]:
        """
        Check/modify incoming data.
        Returns (allowed, possibly_modified_data).
        """
        return True, data

    def on_connect(self, ctx: ConnectionContext):
        """Called when connection is established."""
        pass

    def on_close(self, ctx: ConnectionContext):
        """Called when connection is closed."""
        pass


class NetworkRuleEngine:
    """Manages and evaluates network access control rules."""

    def __init__(self):
        self.rules: list[NetworkRule] = []
        self.verbose = False

    def add_rule(self, rule: NetworkRule):
        self.rules.append(rule)
        if self.verbose:
            print(f"[rules] Added: {rule.name} - {rule.description}")

    def check_connect(self, ctx: ConnectionContext) -> bool:
        for rule in self.rules:
            if not rule.check_connect(ctx):
                if self.verbose:
                    print(f"[DENIED by {rule.name}] {ctx.dst_host}:{ctx.dst_port}")
                return False
        if self.verbose:
            print(f"[ALLOWED] {ctx.dst_host}:{ctx.dst_port}")
        return True

    def check_send(self, ctx: ConnectionContext, data: bytes) -> tuple[bool, bytes]:
        for rule in self.rules:
            allowed, data = rule.check_send(ctx, data)
            if not allowed:
                return False, b''
        return True, data

    def check_receive(self, ctx: ConnectionContext, data: bytes) -> tuple[bool, bytes]:
        for rule in self.rules:
            allowed, data = rule.check_receive(ctx, data)
            if not allowed:
                return False, b''
        return True, data

    def on_connect(self, ctx: ConnectionContext):
        for rule in self.rules:
            rule.on_connect(ctx)

    def on_close(self, ctx: ConnectionContext):
        for rule in self.rules:
            rule.on_close(ctx)


# ============== Example Rules ==============

class LoggingRule(NetworkRule):
    """Log all connections."""

    def __init__(self, log_file: str = None):
        super().__init__("Logging", "Log all network connections")
        self.log_file = log_file

    def _log(self, msg: str):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{timestamp}] {msg}"
        print(line)
        if self.log_file:
            with open(self.log_file, 'a') as f:
                f.write(line + "\n")

    def on_connect(self, ctx: ConnectionContext):
        self._log(f"CONNECT {ctx.dst_host}:{ctx.dst_port}")

    def on_close(self, ctx: ConnectionContext):
        self._log(f"CLOSE {ctx.dst_host}:{ctx.dst_port} "
                  f"(sent={ctx.bytes_sent}, recv={ctx.bytes_received})")


class HostWhitelistRule(NetworkRule):
    """Only allow connections to whitelisted hosts."""

    def __init__(self, allowed_hosts: list[str], allowed_ports: list[int] = None):
        super().__init__("HostWhitelist", f"Allow only: {allowed_hosts}")
        self.allowed_hosts = allowed_hosts
        self.allowed_ports = allowed_ports

    def check_connect(self, ctx: ConnectionContext) -> bool:
        # Check port first
        if self.allowed_ports and ctx.dst_port not in self.allowed_ports:
            return False

        # Check host
        for pattern in self.allowed_hosts:
            if pattern.startswith("*."):
                # Wildcard domain match
                suffix = pattern[1:]  # .example.com
                if ctx.dst_host.endswith(suffix) or ctx.dst_host == pattern[2:]:
                    return True
            elif pattern == ctx.dst_host:
                return True

            # Try regex match
            try:
                if re.match(pattern, ctx.dst_host):
                    return True
            except re.error:
                pass

        return False


class HostBlacklistRule(NetworkRule):
    """Block connections to blacklisted hosts."""

    def __init__(self, blocked_hosts: list[str]):
        super().__init__("HostBlacklist", f"Block: {blocked_hosts}")
        self.blocked_hosts = blocked_hosts

    def check_connect(self, ctx: ConnectionContext) -> bool:
        for pattern in self.blocked_hosts:
            if pattern.startswith("*."):
                suffix = pattern[1:]
                if ctx.dst_host.endswith(suffix) or ctx.dst_host == pattern[2:]:
                    return False
            elif pattern == ctx.dst_host:
                return False

        return True


class PortRule(NetworkRule):
    """Control access by port."""

    def __init__(self, allowed_ports: list[int] = None, blocked_ports: list[int] = None):
        super().__init__("PortRule", "Port-based access control")
        self.allowed_ports = set(allowed_ports) if allowed_ports else None
        self.blocked_ports = set(blocked_ports) if blocked_ports else set()

    def check_connect(self, ctx: ConnectionContext) -> bool:
        if ctx.dst_port in self.blocked_ports:
            return False
        if self.allowed_ports is not None:
            return ctx.dst_port in self.allowed_ports
        return True


class RateLimitRule(NetworkRule):
    """Limit connection rate and bandwidth."""

    def __init__(self, max_connections_per_minute: int = 60,
                 max_bytes_per_connection: int = None):
        super().__init__("RateLimit", "Rate limiting")
        self.max_conn_per_min = max_connections_per_minute
        self.max_bytes = max_bytes_per_connection
        self.connections = []

    def check_connect(self, ctx: ConnectionContext) -> bool:
        now = datetime.now()
        # Clean old entries
        self.connections = [t for t in self.connections
                           if (now - t).seconds < 60]

        if len(self.connections) >= self.max_conn_per_min:
            return False

        self.connections.append(now)
        return True

    def check_send(self, ctx: ConnectionContext, data: bytes) -> tuple[bool, bytes]:
        if self.max_bytes and ctx.bytes_sent + len(data) > self.max_bytes:
            return False, b''
        return True, data


class LambdaRule(NetworkRule):
    """Create rules from lambda functions."""

    def __init__(self, name: str,
                 connect_fn: Callable[[ConnectionContext], bool] = None,
                 send_fn: Callable[[ConnectionContext, bytes], tuple[bool, bytes]] = None,
                 receive_fn: Callable[[ConnectionContext, bytes], tuple[bool, bytes]] = None):
        super().__init__(name, "Custom lambda rule")
        self._connect_fn = connect_fn
        self._send_fn = send_fn
        self._receive_fn = receive_fn

    def check_connect(self, ctx: ConnectionContext) -> bool:
        return self._connect_fn(ctx) if self._connect_fn else True

    def check_send(self, ctx: ConnectionContext, data: bytes) -> tuple[bool, bytes]:
        return self._send_fn(ctx, data) if self._send_fn else (True, data)

    def check_receive(self, ctx: ConnectionContext, data: bytes) -> tuple[bool, bytes]:
        return self._receive_fn(ctx, data) if self._receive_fn else (True, data)


# ============== SOCKS5 Proxy Server ==============

class Socks5Server:
    """
    SOCKS5 proxy server that applies network rules.

    SOCKS5 protocol allows proxying arbitrary TCP connections,
    making it ideal for transparent network interception.
    """

    SOCKS_VERSION = 5

    def __init__(self, host: str, port: int, rules: NetworkRuleEngine):
        self.host = host
        self.port = port
        self.rules = rules

    async def start(self):
        server = await asyncio.start_server(
            self.handle_client, self.host, self.port
        )
        addr = server.sockets[0].getsockname()
        print(f"[proxy] SOCKS5 proxy listening on {addr[0]}:{addr[1]}")

        async with server:
            await server.serve_forever()

    async def handle_client(self, reader: asyncio.StreamReader,
                           writer: asyncio.StreamWriter):
        try:
            await self._handle_socks5(reader, writer)
        except Exception as e:
            print(f"[proxy] Error: {e}")
        finally:
            writer.close()
            await writer.wait_closed()

    async def _handle_socks5(self, reader: asyncio.StreamReader,
                             writer: asyncio.StreamWriter):
        # Get client address
        peername = writer.get_extra_info('peername')
        src_host, src_port = peername[0], peername[1]

        # SOCKS5 greeting
        header = await reader.readexactly(2)
        version, nmethods = header

        if version != self.SOCKS_VERSION:
            writer.close()
            return

        # Read auth methods
        methods = await reader.readexactly(nmethods)

        # No authentication required (method 0)
        writer.write(bytes([self.SOCKS_VERSION, 0]))
        await writer.drain()

        # SOCKS5 request
        header = await reader.readexactly(4)
        version, cmd, _, atyp = header

        if cmd != 1:  # Only CONNECT supported
            writer.write(bytes([self.SOCKS_VERSION, 7, 0, 1, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
            return

        # Parse destination address
        if atyp == 1:  # IPv4
            addr_bytes = await reader.readexactly(4)
            dst_host = socket.inet_ntoa(addr_bytes)
        elif atyp == 3:  # Domain name
            length = (await reader.readexactly(1))[0]
            dst_host = (await reader.readexactly(length)).decode()
        elif atyp == 4:  # IPv6
            addr_bytes = await reader.readexactly(16)
            dst_host = socket.inet_ntop(socket.AF_INET6, addr_bytes)
        else:
            return

        dst_port = struct.unpack('!H', await reader.readexactly(2))[0]

        # Create connection context
        ctx = ConnectionContext(
            src_host=src_host,
            src_port=src_port,
            dst_host=dst_host,
            dst_port=dst_port,
            timestamp=datetime.now(),
            protocol='tcp'
        )

        # Check rules
        if not self.rules.check_connect(ctx):
            # Connection refused
            writer.write(bytes([self.SOCKS_VERSION, 2, 0, 1, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
            return

        # Connect to destination
        try:
            remote_reader, remote_writer = await asyncio.open_connection(
                dst_host, dst_port
            )
        except Exception as e:
            print(f"[proxy] Failed to connect to {dst_host}:{dst_port}: {e}")
            writer.write(bytes([self.SOCKS_VERSION, 4, 0, 1, 0, 0, 0, 0, 0, 0]))
            await writer.drain()
            return

        # Success response
        writer.write(bytes([self.SOCKS_VERSION, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
        await writer.drain()

        self.rules.on_connect(ctx)

        # Relay data bidirectionally
        try:
            await asyncio.gather(
                self._relay(reader, remote_writer, ctx, 'send'),
                self._relay(remote_reader, writer, ctx, 'receive')
            )
        except Exception:
            pass
        finally:
            remote_writer.close()
            self.rules.on_close(ctx)

    async def _relay(self, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter,
                     ctx: ConnectionContext,
                     direction: str):
        """Relay data between client and server, applying rules."""
        try:
            while True:
                data = await reader.read(8192)
                if not data:
                    break

                # Apply rules
                if direction == 'send':
                    allowed, data = self.rules.check_send(ctx, data)
                    ctx.bytes_sent += len(data)
                else:
                    allowed, data = self.rules.check_receive(ctx, data)
                    ctx.bytes_received += len(data)

                if not allowed:
                    break

                # Parse HTTP if this looks like HTTP
                if ctx.http_method is None and direction == 'send':
                    self._parse_http(ctx, data)

                writer.write(data)
                await writer.drain()
        except Exception:
            pass

    def _parse_http(self, ctx: ConnectionContext, data: bytes):
        """Try to parse HTTP request for additional context."""
        try:
            lines = data.split(b'\r\n')
            if lines:
                first_line = lines[0].decode('utf-8', errors='ignore')
                parts = first_line.split(' ')
                if len(parts) >= 2 and parts[0] in ('GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH'):
                    ctx.http_method = parts[0]
                    ctx.http_path = parts[1]

                    # Find Host header
                    for line in lines[1:]:
                        if line.lower().startswith(b'host:'):
                            ctx.http_host = line[5:].strip().decode('utf-8', errors='ignore')
                            break
        except Exception:
            pass


# ============== HTTP Proxy Server ==============

class HttpProxyServer:
    """
    HTTP/HTTPS proxy server for more detailed HTTP inspection.
    Use this when you need to inspect/modify HTTP content.
    """

    def __init__(self, host: str, port: int, rules: NetworkRuleEngine):
        self.host = host
        self.port = port
        self.rules = rules

    async def start(self):
        server = await asyncio.start_server(
            self.handle_client, self.host, self.port
        )
        addr = server.sockets[0].getsockname()
        print(f"[proxy] HTTP proxy listening on {addr[0]}:{addr[1]}")

        async with server:
            await server.serve_forever()

    async def handle_client(self, reader: asyncio.StreamReader,
                           writer: asyncio.StreamWriter):
        try:
            # Read HTTP request
            request_line = await reader.readline()
            if not request_line:
                return

            request = request_line.decode('utf-8', errors='ignore').strip()
            parts = request.split(' ')

            if len(parts) < 2:
                return

            method = parts[0]

            if method == 'CONNECT':
                # HTTPS tunnel
                await self._handle_connect(parts[1], reader, writer)
            else:
                # Regular HTTP
                await self._handle_http(method, parts[1], reader, writer)
        except Exception as e:
            print(f"[proxy] HTTP error: {e}")
        finally:
            writer.close()
            await writer.wait_closed()

    async def _handle_connect(self, target: str, reader, writer):
        """Handle HTTPS CONNECT tunnel."""
        # Parse host:port
        if ':' in target:
            host, port = target.rsplit(':', 1)
            port = int(port)
        else:
            host, port = target, 443

        # Read and discard headers
        while True:
            line = await reader.readline()
            if line == b'\r\n' or not line:
                break

        peername = writer.get_extra_info('peername')
        ctx = ConnectionContext(
            src_host=peername[0],
            src_port=peername[1],
            dst_host=host,
            dst_port=port,
            timestamp=datetime.now(),
            protocol='tcp'
        )

        if not self.rules.check_connect(ctx):
            writer.write(b'HTTP/1.1 403 Forbidden\r\n\r\n')
            await writer.drain()
            return

        try:
            remote_reader, remote_writer = await asyncio.open_connection(host, port)
            writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await writer.drain()

            self.rules.on_connect(ctx)

            # Tunnel data
            await asyncio.gather(
                self._tunnel(reader, remote_writer, ctx, 'send'),
                self._tunnel(remote_reader, writer, ctx, 'receive')
            )
        except Exception as e:
            writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
            await writer.drain()
        finally:
            self.rules.on_close(ctx)

    async def _tunnel(self, reader, writer, ctx, direction):
        try:
            while True:
                data = await reader.read(8192)
                if not data:
                    break
                if direction == 'send':
                    ctx.bytes_sent += len(data)
                else:
                    ctx.bytes_received += len(data)
                writer.write(data)
                await writer.drain()
        except Exception:
            pass

    async def _handle_http(self, method, url, reader, writer):
        """Handle regular HTTP request."""
        # Parse URL
        if url.startswith('http://'):
            url = url[7:]
            if '/' in url:
                host_port, path = url.split('/', 1)
                path = '/' + path
            else:
                host_port = url
                path = '/'
        else:
            host_port = url
            path = '/'

        if ':' in host_port:
            host, port = host_port.rsplit(':', 1)
            port = int(port)
        else:
            host, port = host_port, 80

        peername = writer.get_extra_info('peername')
        ctx = ConnectionContext(
            src_host=peername[0],
            src_port=peername[1],
            dst_host=host,
            dst_port=port,
            timestamp=datetime.now(),
            protocol='tcp',
            http_method=method,
            http_path=path,
            http_host=host
        )

        if not self.rules.check_connect(ctx):
            writer.write(b'HTTP/1.1 403 Forbidden\r\n\r\n')
            await writer.drain()
            return

        # Read headers
        headers = []
        while True:
            line = await reader.readline()
            if line == b'\r\n' or not line:
                break
            headers.append(line)

        # Forward request
        try:
            remote_reader, remote_writer = await asyncio.open_connection(host, port)

            # Send request
            request = f'{method} {path} HTTP/1.1\r\n'.encode()
            remote_writer.write(request)
            for header in headers:
                remote_writer.write(header)
            remote_writer.write(b'\r\n')
            await remote_writer.drain()

            # Read and forward response
            while True:
                data = await remote_reader.read(8192)
                if not data:
                    break
                writer.write(data)
                await writer.drain()

            remote_writer.close()
        except Exception as e:
            writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
            await writer.drain()


def load_rules_from_file(filepath: str, engine: NetworkRuleEngine):
    """Load custom rules from a Python file."""
    spec = importlib.util.spec_from_file_location("custom_rules", filepath)
    module = importlib.util.module_from_spec(spec)

    # Make rule classes available
    module.NetworkRule = NetworkRule
    module.LambdaRule = LambdaRule
    module.LoggingRule = LoggingRule
    module.HostWhitelistRule = HostWhitelistRule
    module.HostBlacklistRule = HostBlacklistRule
    module.PortRule = PortRule
    module.RateLimitRule = RateLimitRule
    module.ConnectionContext = ConnectionContext
    module.engine = engine

    spec.loader.exec_module(module)

    if hasattr(module, 'get_rules'):
        for rule in module.get_rules():
            engine.add_rule(rule)


def main():
    parser = argparse.ArgumentParser(
        description='Network security proxy with custom access control'
    )
    parser.add_argument('--host', default='0.0.0.0', help='Listen address')
    parser.add_argument('--port', '-p', type=int, default=1080, help='Listen port')
    parser.add_argument('--rules', '-r', help='Python file with custom rules')
    parser.add_argument('--http', action='store_true', help='Run as HTTP proxy instead of SOCKS5')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')

    args = parser.parse_args()

    engine = NetworkRuleEngine()
    engine.verbose = args.verbose

    if args.rules:
        load_rules_from_file(args.rules, engine)

    if not engine.rules:
        print("[proxy] Warning: No rules configured. All connections allowed.")
        engine.add_rule(LoggingRule())

    if args.http:
        server = HttpProxyServer(args.host, args.port, engine)
    else:
        server = Socks5Server(args.host, args.port, engine)

    try:
        asyncio.run(server.start())
    except KeyboardInterrupt:
        print("\n[proxy] Shutting down")


if __name__ == '__main__':
    main()
