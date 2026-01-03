#!/bin/bash
#
# Run a Docker container with FUSE-controlled access to host filesystem.
#
# Usage:
#   ./run.sh              # Start interactive shell
#   ./run.sh <command>    # Run a specific command
#
# The container has:
#   - Read-only access to host binaries (/bin, /usr/bin, etc.) - controlled by FUSE rules
#   - Read-write access to ./workspace
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

cleanup() {
    log_info "Cleaning up..."
    if mountpoint -q "$SCRIPT_DIR/docker_root" 2>/dev/null; then
        fusermount -u "$SCRIPT_DIR/docker_root" 2>/dev/null || true
    fi
    # Clean up the shared mount
    sudo umount "$SCRIPT_DIR/docker_root" 2>/dev/null || true
}

trap cleanup EXIT

check_prereqs() {
    if ! command -v fusermount &> /dev/null; then
        log_error "fusermount not found. Install fuse: sudo apt install fuse"
        exit 1
    fi

    if ! command -v docker &> /dev/null; then
        log_error "docker not found. Please install Docker."
        exit 1
    fi

    if ! python3 -c "import fuse" 2>/dev/null; then
        log_error "fusepy not found. Install it: pip3 install fusepy"
        exit 1
    fi

    if ! grep -q "^user_allow_other" /etc/fuse.conf 2>/dev/null; then
        log_warn "user_allow_other not enabled in /etc/fuse.conf"
        log_info "Attempting to enable it (requires sudo)..."
        sudo sed -i 's/#user_allow_other/user_allow_other/' /etc/fuse.conf
        if ! grep -q "^user_allow_other" /etc/fuse.conf; then
            log_error "Failed to enable user_allow_other"
            exit 1
        fi
        log_info "user_allow_other enabled"
    fi
}

mount_fuse() {
    mkdir -p "$SCRIPT_DIR/docker_root"
    mkdir -p "$SCRIPT_DIR/workspace"

    # Unmount if already mounted
    if mountpoint -q "$SCRIPT_DIR/docker_root" 2>/dev/null; then
        log_info "Unmounting existing FUSE mount..."
        fusermount -u "$SCRIPT_DIR/docker_root"
        sudo umount "$SCRIPT_DIR/docker_root" 2>/dev/null || true
        sleep 1
    fi

    # Create a shared mount point so Docker can see the FUSE mount
    log_info "Setting up shared mount propagation..."
    sudo mount --bind "$SCRIPT_DIR/docker_root" "$SCRIPT_DIR/docker_root"
    sudo mount --make-shared "$SCRIPT_DIR/docker_root"

    log_info "Mounting FUSE filesystem..."
    python3 "$SCRIPT_DIR/security_fuse.py" / "$SCRIPT_DIR/docker_root" \
        --rules "$SCRIPT_DIR/docker_rules.py" \
        --allow-other &

    FUSE_PID=$!
    echo "$FUSE_PID" > "$SCRIPT_DIR/.fuse_pid"
    sleep 2

    if ! mountpoint -q "$SCRIPT_DIR/docker_root"; then
        log_error "Failed to mount FUSE filesystem"
        exit 1
    fi

    log_info "FUSE filesystem mounted (PID: $FUSE_PID)"
}

run_docker() {
    log_info "Starting Docker container..."
    log_info "Workspace: $SCRIPT_DIR/workspace"
    echo ""

    docker build -t fuse-sandbox -q . > /dev/null

    # Common mount options
    MOUNTS=(
        "--mount" "type=bind,source=$SCRIPT_DIR/docker_root/bin,target=/bin,readonly,bind-propagation=rslave"
        "--mount" "type=bind,source=$SCRIPT_DIR/docker_root/usr,target=/usr,readonly,bind-propagation=rslave"
        "--mount" "type=bind,source=$SCRIPT_DIR/docker_root/lib,target=/lib,readonly,bind-propagation=rslave"
        "--mount" "type=bind,source=$SCRIPT_DIR/docker_root/lib64,target=/lib64,readonly,bind-propagation=rslave"
        "--mount" "type=bind,source=$SCRIPT_DIR/workspace,target=/workspace"
    )

    # Add Claude Code paths if they exist
    if [ -d "$SCRIPT_DIR/docker_root/home/buck/.nvm" ]; then
        MOUNTS+=("--mount" "type=bind,source=$SCRIPT_DIR/docker_root/home/buck/.nvm,target=/home/buck/.nvm,readonly,bind-propagation=rslave")
    fi
    if [ -d "$SCRIPT_DIR/docker_root/home/buck/.claude" ]; then
        MOUNTS+=("--mount" "type=bind,source=$SCRIPT_DIR/docker_root/home/buck/.claude,target=/home/buck/.claude,readonly,bind-propagation=rslave")
    fi

    # Environment for Claude Code
    ENV_VARS=(
        "-e" "PATH=/home/buck/.nvm/versions/node/v20.19.5/bin:/usr/bin:/bin"
        "-e" "HOME=/home/buck"
    )

    # Pass through API key if set
    if [ -n "$ANTHROPIC_API_KEY" ]; then
        ENV_VARS+=("-e" "ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY")
    fi

    if [ $# -eq 0 ]; then
        docker run -it --rm "${MOUNTS[@]}" "${ENV_VARS[@]}" -w /workspace fuse-sandbox /bin/bash
    else
        docker run -it --rm "${MOUNTS[@]}" "${ENV_VARS[@]}" -w /workspace fuse-sandbox "$@"
    fi
}

main() {
    log_info "FUSE-secured Docker sandbox"
    echo ""

    check_prereqs
    mount_fuse

    echo ""
    log_info "Access rules:"
    echo "  - READ:  /bin, /usr/bin, /lib, /usr/lib, etc. (host binaries)"
    echo "  - WRITE: /workspace only"
    echo ""

    run_docker "$@"
}

main "$@"
