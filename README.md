# Claude Code Sandbox

A security sandbox for running Claude Code with filesystem and network isolation.

## Overview

This system runs Claude Code inside a Docker container with two layers of protection:

1. **Filesystem isolation (FUSE)**: A custom FUSE filesystem proxies access to the host, enforcing read/write rules at the filesystem level
2. **Network isolation (nfqueue)**: An IP-level packet filter inspects all network traffic, allowing only whitelisted destinations

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│  Docker Container (Sandbox)                                     │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │ Claude Code                                               │  │
│  │  • Uses host binaries (python, gcc, git, node)            │  │
│  │  • Can ONLY write to current directory + ~/.claude        │  │
│  │  • Network filtered through gateway                       │  │
│  └───────────────────────────────────────────────────────────┘  │
│                    │                           │                 │
│              FUSE mount                   TCP traffic            │
│         (filesystem rules)            (packet filtering)         │
└────────────────────┼───────────────────────────┼─────────────────┘
                     │                           │
              ┌──────┴──────┐             ┌──────┴──────┐
              │ FUSE Proxy  │             │   Gateway   │
              │ (Python)    │             │  Container  │
              │             │             │  (nfqueue)  │
              └─────────────┘             └─────────────┘
```

## Installation

```bash
# Dependencies
sudo apt install fuse
pip3 install fusepy NetfilterQueue

# Enable FUSE for Docker
sudo sed -i 's/#user_allow_other/user_allow_other/' /etc/fuse.conf

# Add to PATH (optional)
sudo ln -s /path/to/claude-sandbox /usr/local/bin/claude-sandbox
```

## Usage

```bash
# Basic sandbox (filesystem isolation only)
cd /path/to/your/project
claude-sandbox

# With network filtering (whitelist mode)
claude-sandbox --filter-network

# No network access at all
claude-sandbox --no-network

# Run with a prompt
claude-sandbox "fix the failing tests"
```

## Security Model

### Filesystem Access (FUSE)

| Access | Paths |
|--------|-------|
| **WRITE** | Current directory, `~/.claude` |
| **READ** | `/bin`, `/usr/bin`, `/lib`, `~/.nvm`, `~/.config` |
| **DENY** | `~/.ssh`, `/etc/shadow`, `.sandbox-logs` |

### Network Access (with `--filter-network`)

| Access | Destinations |
|--------|--------------|
| **ALLOW** | `api.anthropic.com`, `registry.npmjs.org`, `pypi.org`, `github.com`, DNS |
| **DENY** | Everything else |

### Dynamic Domain Access

The sandbox can request access to additional domains at runtime:

```bash
# Inside the sandbox
sandbox-allow-domain api.example.com "Need to call external API"
```

All requests are logged to `.sandbox-logs/privilege_escalations.log` (which the sandbox cannot read).

## Files

| File | Description |
|------|-------------|
| `claude-sandbox` | Main wrapper script |
| `security_fuse.py` | FUSE filesystem with rule engine |
| `packet_filter.py` | IP-level packet filter using nfqueue |
| `claude_network_rules.py` | Network whitelist rules |
| `sandbox-allow-domain` | Command to request domain access |
| `Dockerfile` | Sandbox container |
| `Dockerfile.gateway` | Network gateway container |

## How It Works

### FUSE Filesystem

The `security_fuse.py` script creates a FUSE mount that proxies the host filesystem. Every file operation (read, write, create, delete) passes through Python code that checks access rules:

```python
class AccessRule:
    def check_read(self, path: str, context: dict) -> bool:
        """Return True if read access is allowed."""

    def check_write(self, path: str, context: dict) -> bool:
        """Return True if write access is allowed."""
```

### Network Packet Filter

The `packet_filter.py` script uses Linux's `nfqueue` to intercept packets at the IP level. Every packet is sent to userspace where Python code decides whether to accept or drop it:

```python
class PacketRule:
    def check_packet(self, ctx: PacketContext, conn: ConnectionState) -> bool:
        """Return True to accept packet, False to drop."""
```

This is analogous to FUSE but for network traffic.

### Privilege Escalation Logging

When `sandbox-allow-domain` is called:

1. The command sends a TCP request to the gateway container (port 9999)
2. The gateway adds the domain to its whitelist
3. The gateway logs the request to `.sandbox-logs/`
4. Future packets to that domain are allowed

The logs are mounted from the host but blocked from the container via FUSE rules.

## Example Rules

### Custom Filesystem Rule

```python
class MyRule(AccessRule):
    def check_write(self, path: str, context: dict) -> bool:
        # Only allow writing to .txt files
        return path.endswith('.txt')
```

### Custom Network Rule

```python
class MyNetRule(PacketRule):
    def check_packet(self, ctx: PacketContext, conn) -> bool:
        # Block all traffic to port 22
        return ctx.dst_port != 22
```

## License

MIT
