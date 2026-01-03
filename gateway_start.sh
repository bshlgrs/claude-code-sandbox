#!/bin/bash
#
# Gateway container startup script
#
# Sets up packet filtering using iptables + nfqueue
# Also runs a server to accept dynamic domain allow requests
#

echo "[gateway] Starting network gateway..."
echo "[gateway] Log directory: ${SANDBOX_LOG_DIR:-/logs}"

# Enable IP forwarding (may already be set via Docker sysctl)
echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo "[gateway] IP forwarding already enabled via sysctl"

# Get the interface (usually eth0 in Docker)
IFACE=$(ip route | grep default | awk '{print $5}')
echo "[gateway] Interface: $IFACE"

# Clear existing rules
iptables -F
iptables -t nat -F
iptables -X 2>/dev/null || true

# Set up NAT for forwarded traffic
iptables -t nat -A POSTROUTING -o $IFACE -j MASQUERADE

# Send FORWARD packets to NFQUEUE for filtering
# This catches all packets being routed through this container
iptables -A FORWARD -j NFQUEUE --queue-num 0

# Allow connections to port 9999 (domain request server) from sandbox
iptables -A INPUT -p tcp --dport 9999 -j ACCEPT

echo "[gateway] iptables configured"
echo "[gateway] Starting packet filter with domain request server on port 9999..."

# Run the packet filter
exec python3 /app/packet_filter.py \
    --queue-num 0 \
    --rules /app/claude_network_rules.py \
    --verbose
