#!/usr/bin/env python3
"""
IP-Level Packet Filter (Network FUSE)

Intercepts network packets at the IP level using netfilter queue,
allowing arbitrary Python code to inspect, modify, or drop packets.

This is analogous to FUSE for filesystems - packets are sent to
userspace for processing before being allowed through.

Usage:
    sudo python3 packet_filter.py --queue-num 0 --rules network_rules.py

Requires iptables rules to send packets to the queue:
    iptables -A OUTPUT -j NFQUEUE --queue-num 0
    iptables -A INPUT -j NFQUEUE --queue-num 0
"""
from __future__ import annotations

import argparse
import importlib.util
import socket
import struct
import sys
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional, Dict, Set
from collections import defaultdict

from netfilterqueue import NetfilterQueue


@dataclass
class PacketContext:
    """Context for each packet, similar to FUSE's context."""
    timestamp: datetime
    direction: str  # 'inbound' or 'outbound'

    # IP layer
    src_ip: str
    dst_ip: str
    protocol: int  # 6=TCP, 17=UDP, 1=ICMP

    # Transport layer (TCP/UDP)
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    # TCP flags
    tcp_syn: bool = False
    tcp_ack: bool = False
    tcp_fin: bool = False
    tcp_rst: bool = False

    # Raw packet data
    raw_payload: bytes = b''

    # Connection tracking
    connection_id: Optional[str] = None


@dataclass
class ConnectionState:
    """Track state of a connection."""
    first_seen: datetime
    last_seen: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    bytes_sent: int = 0
    bytes_received: int = 0
    packets_sent: int = 0
    packets_received: int = 0
    state: str = 'new'  # new, established, closing, closed


class PacketRule:
    """Base class for packet filtering rules."""

    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        """
        Return True to accept packet, False to drop.
        This is called for every packet.
        """
        return True

    def modify_packet(self, ctx: PacketContext, data: bytes) -> Optional[bytes]:
        """
        Optionally modify packet data.
        Return None to keep original, or modified bytes.
        """
        return None

    def on_new_connection(self, conn: ConnectionState):
        """Called when a new connection is detected."""
        pass

    def on_connection_close(self, conn: ConnectionState):
        """Called when a connection is closed."""
        pass


class PacketRuleEngine:
    """Manages packet filtering rules and connection tracking."""

    def __init__(self):
        self.rules: list[PacketRule] = []
        self.verbose = False
        self.connections: Dict[str, ConnectionState] = {}
        self.dns_cache: Dict[str, str] = {}  # IP -> hostname

    def add_rule(self, rule: PacketRule):
        self.rules.append(rule)
        if self.verbose:
            print(f"[filter] Added rule: {rule.name}")

    def _get_connection_id(self, ctx: PacketContext) -> str:
        """Generate a unique connection ID."""
        if ctx.src_port and ctx.dst_port:
            # Sort to make bidirectional
            endpoints = sorted([
                (ctx.src_ip, ctx.src_port),
                (ctx.dst_ip, ctx.dst_port)
            ])
            return f"{endpoints[0][0]}:{endpoints[0][1]}-{endpoints[1][0]}:{endpoints[1][1]}"
        return f"{ctx.src_ip}-{ctx.dst_ip}"

    def _update_connection(self, ctx: PacketContext) -> Optional[ConnectionState]:
        """Update connection tracking state."""
        if ctx.protocol not in (6, 17):  # TCP or UDP only
            return None

        conn_id = self._get_connection_id(ctx)
        ctx.connection_id = conn_id
        now = datetime.now()

        if conn_id not in self.connections:
            # New connection
            conn = ConnectionState(
                first_seen=now,
                last_seen=now,
                src_ip=ctx.src_ip,
                dst_ip=ctx.dst_ip,
                src_port=ctx.src_port or 0,
                dst_port=ctx.dst_port or 0,
                state='new'
            )
            self.connections[conn_id] = conn

            for rule in self.rules:
                rule.on_new_connection(conn)
        else:
            conn = self.connections[conn_id]
            conn.last_seen = now

        # Update stats
        if ctx.direction == 'outbound':
            conn.packets_sent += 1
            conn.bytes_sent += len(ctx.raw_payload)
        else:
            conn.packets_received += 1
            conn.bytes_received += len(ctx.raw_payload)

        # Track TCP state
        if ctx.protocol == 6:
            if ctx.tcp_syn and not ctx.tcp_ack:
                conn.state = 'syn_sent'
            elif ctx.tcp_syn and ctx.tcp_ack:
                conn.state = 'established'
            elif ctx.tcp_fin or ctx.tcp_rst:
                conn.state = 'closing'
                for rule in self.rules:
                    rule.on_connection_close(conn)

        return conn

    def check_packet(self, ctx: PacketContext) -> tuple[bool, Optional[bytes]]:
        """Check packet against all rules."""
        conn = self._update_connection(ctx)

        for rule in self.rules:
            if not rule.check_packet(ctx, conn):
                if self.verbose:
                    print(f"[DROP by {rule.name}] {ctx.src_ip}:{ctx.src_port} -> "
                          f"{ctx.dst_ip}:{ctx.dst_port}")
                return False, None

        # Check for modifications
        modified_data = None
        for rule in self.rules:
            mod = rule.modify_packet(ctx, ctx.raw_payload)
            if mod is not None:
                modified_data = mod

        if self.verbose and modified_data is None:
            proto = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(ctx.protocol, str(ctx.protocol))
            print(f"[ACCEPT] {proto} {ctx.src_ip}:{ctx.src_port} -> "
                  f"{ctx.dst_ip}:{ctx.dst_port}")

        return True, modified_data


# ============== Example Rules ==============

class LoggingRule(PacketRule):
    """Log all packets."""

    def __init__(self, log_file: str = None):
        super().__init__("PacketLog", "Log all packets")
        self.log_file = log_file

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        proto = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(ctx.protocol, '?')
        msg = (f"{ctx.timestamp.strftime('%H:%M:%S')} {ctx.direction:8} {proto:4} "
               f"{ctx.src_ip}:{ctx.src_port} -> {ctx.dst_ip}:{ctx.dst_port}")

        if self.log_file:
            with open(self.log_file, 'a') as f:
                f.write(msg + "\n")
        else:
            print(f"[log] {msg}")

        return True


class IPWhitelistRule(PacketRule):
    """Only allow connections to whitelisted IPs/ranges."""

    def __init__(self, allowed_ips: list[str], allowed_ports: list[int] = None):
        super().__init__("IPWhitelist", f"Allow only: {allowed_ips}")
        self.allowed_ips = self._parse_ips(allowed_ips)
        self.allowed_ports = set(allowed_ports) if allowed_ports else None

    def _parse_ips(self, ips: list[str]) -> list:
        """Parse IP addresses and CIDR ranges."""
        import ipaddress
        result = []
        for ip in ips:
            try:
                if '/' in ip:
                    result.append(ipaddress.ip_network(ip, strict=False))
                else:
                    result.append(ipaddress.ip_address(ip))
            except ValueError:
                # Might be a hostname - resolve it
                try:
                    resolved = socket.gethostbyname(ip)
                    result.append(ipaddress.ip_address(resolved))
                except socket.gaierror:
                    pass
        return result

    def _ip_allowed(self, ip_str: str) -> bool:
        import ipaddress
        try:
            ip = ipaddress.ip_address(ip_str)
            for allowed in self.allowed_ips:
                if hasattr(allowed, 'network_address'):  # Is a network
                    if ip in allowed:
                        return True
                elif ip == allowed:
                    return True
        except ValueError:
            pass
        return False

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        # Check port first
        if self.allowed_ports and ctx.dst_port not in self.allowed_ports:
            return False

        # Check destination IP
        return self._ip_allowed(ctx.dst_ip)


class IPBlacklistRule(PacketRule):
    """Block connections to blacklisted IPs."""

    def __init__(self, blocked_ips: list[str]):
        super().__init__("IPBlacklist", f"Block: {blocked_ips}")
        self.blocked_ips = self._parse_ips(blocked_ips)

    def _parse_ips(self, ips: list[str]) -> list:
        import ipaddress
        result = []
        for ip in ips:
            try:
                if '/' in ip:
                    result.append(ipaddress.ip_network(ip, strict=False))
                else:
                    result.append(ipaddress.ip_address(ip))
            except ValueError:
                pass
        return result

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        import ipaddress
        try:
            ip = ipaddress.ip_address(ctx.dst_ip)
            for blocked in self.blocked_ips:
                if hasattr(blocked, 'network_address'):
                    if ip in blocked:
                        return False
                elif ip == blocked:
                    return False
        except ValueError:
            pass
        return True


class PortRule(PacketRule):
    """Control access by port."""

    def __init__(self, allowed_ports: list[int] = None, blocked_ports: list[int] = None):
        super().__init__("PortRule", "Port-based filtering")
        self.allowed = set(allowed_ports) if allowed_ports else None
        self.blocked = set(blocked_ports) if blocked_ports else set()

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        if ctx.dst_port in self.blocked:
            return False
        if self.allowed is not None:
            return ctx.dst_port in self.allowed
        return True


class DomainRule(PacketRule):
    """
    Filter by domain name (requires DNS resolution tracking).
    Works by monitoring DNS queries and caching IP->domain mappings.
    """

    def __init__(self, allowed_domains: list[str] = None,
                 blocked_domains: list[str] = None):
        super().__init__("DomainRule", "Domain-based filtering")
        self.allowed = allowed_domains or []
        self.blocked = blocked_domains or []
        self.ip_to_domain: Dict[str, str] = {}

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        # Check if this is a DNS response (port 53) and extract mappings
        if ctx.src_port == 53 and ctx.raw_payload:
            self._parse_dns_response(ctx.raw_payload)

        # Look up domain for destination IP
        domain = self.ip_to_domain.get(ctx.dst_ip)

        if domain:
            # Check blocked first
            for pattern in self.blocked:
                if self._domain_matches(domain, pattern):
                    return False

            # Check allowed
            if self.allowed:
                for pattern in self.allowed:
                    if self._domain_matches(domain, pattern):
                        return True
                return False

        return True

    def _domain_matches(self, domain: str, pattern: str) -> bool:
        if pattern.startswith('*.'):
            suffix = pattern[1:]  # .example.com
            return domain.endswith(suffix) or domain == pattern[2:]
        return domain == pattern

    def _parse_dns_response(self, payload: bytes):
        """Extract IP->domain mappings from DNS response."""
        # Skip UDP header if present
        try:
            # Very basic DNS parsing - in production use dnspython
            if len(payload) < 12:
                return

            # Skip transaction ID and flags
            qdcount = struct.unpack('!H', payload[4:6])[0]
            ancount = struct.unpack('!H', payload[6:8])[0]

            if ancount == 0:
                return

            # This is simplified - real DNS parsing is more complex
            # For production, use scapy or dnspython
        except Exception:
            pass


class ProtocolRule(PacketRule):
    """Filter by protocol."""

    def __init__(self, allowed_protocols: list[str] = None,
                 blocked_protocols: list[str] = None):
        proto_map = {'tcp': 6, 'udp': 17, 'icmp': 1}
        self.allowed = set(proto_map.get(p.lower(), int(p))
                          for p in (allowed_protocols or []))
        self.blocked = set(proto_map.get(p.lower(), int(p))
                          for p in (blocked_protocols or []))
        super().__init__("ProtocolRule", "Protocol filtering")

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        if ctx.protocol in self.blocked:
            return False
        if self.allowed:
            return ctx.protocol in self.allowed
        return True


class RateLimitRule(PacketRule):
    """Rate limit connections."""

    def __init__(self, max_new_connections_per_second: int = 10,
                 max_packets_per_second: int = 1000):
        super().__init__("RateLimit", "Rate limiting")
        self.max_new_conn = max_new_connections_per_second
        self.max_packets = max_packets_per_second
        self.conn_times: list[datetime] = []
        self.packet_times: list[datetime] = []

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        now = datetime.now()

        # Clean old entries
        one_second_ago = now.timestamp() - 1
        self.packet_times = [t for t in self.packet_times if t.timestamp() > one_second_ago]

        if len(self.packet_times) >= self.max_packets:
            return False

        self.packet_times.append(now)

        # Check new connections
        if conn and conn.state == 'new':
            self.conn_times = [t for t in self.conn_times if t.timestamp() > one_second_ago]
            if len(self.conn_times) >= self.max_new_conn:
                return False
            self.conn_times.append(now)

        return True


class LambdaRule(PacketRule):
    """Create rules from lambda functions."""

    def __init__(self, name: str,
                 check_fn: Callable[[PacketContext, Optional[ConnectionState]], bool] = None,
                 modify_fn: Callable[[PacketContext, bytes], Optional[bytes]] = None):
        super().__init__(name, "Custom lambda rule")
        self._check_fn = check_fn
        self._modify_fn = modify_fn

    def check_packet(self, ctx: PacketContext, conn: Optional[ConnectionState]) -> bool:
        return self._check_fn(ctx, conn) if self._check_fn else True

    def modify_packet(self, ctx: PacketContext, data: bytes) -> Optional[bytes]:
        return self._modify_fn(ctx, data) if self._modify_fn else None


# ============== Packet Parser ==============

def parse_ip_packet(payload: bytes) -> Optional[PacketContext]:
    """Parse IP packet and extract context."""
    if len(payload) < 20:
        return None

    # IP header
    version_ihl = payload[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4

    if version != 4 or len(payload) < ihl:
        return None

    protocol = payload[9]
    src_ip = socket.inet_ntoa(payload[12:16])
    dst_ip = socket.inet_ntoa(payload[16:20])

    ctx = PacketContext(
        timestamp=datetime.now(),
        direction='outbound',  # Will be set by caller
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        raw_payload=payload[ihl:]
    )

    # Parse TCP/UDP header
    if protocol == 6 and len(payload) >= ihl + 20:  # TCP
        tcp_header = payload[ihl:ihl + 20]
        ctx.src_port = struct.unpack('!H', tcp_header[0:2])[0]
        ctx.dst_port = struct.unpack('!H', tcp_header[2:4])[0]
        flags = tcp_header[13]
        ctx.tcp_syn = bool(flags & 0x02)
        ctx.tcp_ack = bool(flags & 0x10)
        ctx.tcp_fin = bool(flags & 0x01)
        ctx.tcp_rst = bool(flags & 0x04)

    elif protocol == 17 and len(payload) >= ihl + 8:  # UDP
        udp_header = payload[ihl:ihl + 8]
        ctx.src_port = struct.unpack('!H', udp_header[0:2])[0]
        ctx.dst_port = struct.unpack('!H', udp_header[2:4])[0]

    return ctx


# ============== Main Filter ==============

class PacketFilter:
    """Main packet filter using netfilter queue."""

    def __init__(self, queue_num: int, rules: PacketRuleEngine):
        self.queue_num = queue_num
        self.rules = rules
        self.nfqueue = NetfilterQueue()

    def start(self):
        """Start the packet filter."""
        self.nfqueue.bind(self.queue_num, self._handle_packet)
        print(f"[filter] Packet filter started on queue {self.queue_num}")
        print("[filter] Waiting for packets...")

        try:
            self.nfqueue.run()
        except KeyboardInterrupt:
            print("\n[filter] Shutting down")
        finally:
            self.nfqueue.unbind()

    def _handle_packet(self, pkt):
        """Handle each packet from the queue."""
        try:
            payload = pkt.get_payload()
            ctx = parse_ip_packet(payload)

            if ctx is None:
                pkt.accept()
                return

            # Determine direction based on source IP
            # (This is simplified - in production check against local IPs)
            ctx.direction = 'outbound'

            allowed, modified = self.rules.check_packet(ctx)

            if allowed:
                if modified:
                    pkt.set_payload(modified)
                pkt.accept()
            else:
                pkt.drop()

        except Exception as e:
            print(f"[filter] Error: {e}")
            pkt.accept()  # Fail open


def load_rules_from_file(filepath: str, engine: PacketRuleEngine):
    """Load custom rules from a Python file."""
    spec = importlib.util.spec_from_file_location("custom_rules", filepath)
    module = importlib.util.module_from_spec(spec)

    # Make classes available
    module.PacketRule = PacketRule
    module.LambdaRule = LambdaRule
    module.LoggingRule = LoggingRule
    module.IPWhitelistRule = IPWhitelistRule
    module.IPBlacklistRule = IPBlacklistRule
    module.PortRule = PortRule
    module.ProtocolRule = ProtocolRule
    module.DomainRule = DomainRule
    module.RateLimitRule = RateLimitRule
    module.PacketContext = PacketContext
    module.ConnectionState = ConnectionState
    module.engine = engine

    spec.loader.exec_module(module)

    if hasattr(module, 'get_rules'):
        for rule in module.get_rules():
            engine.add_rule(rule)


def main():
    parser = argparse.ArgumentParser(
        description='IP-level packet filter (Network FUSE)'
    )
    parser.add_argument('--queue-num', '-q', type=int, default=0,
                        help='NFQUEUE queue number')
    parser.add_argument('--rules', '-r', help='Python file with custom rules')
    parser.add_argument('--verbose', '-v', action='store_true')

    args = parser.parse_args()

    engine = PacketRuleEngine()
    engine.verbose = args.verbose

    if args.rules:
        load_rules_from_file(args.rules, engine)

    if not engine.rules:
        print("[filter] Warning: No rules configured. Adding logging rule.")
        engine.add_rule(LoggingRule())

    pf = PacketFilter(args.queue_num, engine)
    pf.start()


if __name__ == '__main__':
    main()
