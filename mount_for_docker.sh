#!/bin/bash
#
# Mount the security FUSE filesystem for Docker container access
#
# This script mounts the host's root filesystem through the FUSE proxy,
# providing read-only access to system binaries and read-write access to /workspace.
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOUNT_POINT="${SCRIPT_DIR}/docker_root"
WORKSPACE="${SCRIPT_DIR}/workspace"

# Check if user_allow_other is enabled
if ! grep -q "^user_allow_other" /etc/fuse.conf 2>/dev/null; then
    echo "ERROR: user_allow_other is not enabled in /etc/fuse.conf"
    echo ""
    echo "To fix this, run:"
    echo "  sudo sed -i 's/#user_allow_other/user_allow_other/' /etc/fuse.conf"
    echo ""
    echo "This is required for Docker to access the FUSE mount."
    exit 1
fi

# Create directories
mkdir -p "$MOUNT_POINT"
mkdir -p "$WORKSPACE"

# Unmount if already mounted
if mountpoint -q "$MOUNT_POINT" 2>/dev/null; then
    echo "Unmounting existing mount..."
    fusermount -u "$MOUNT_POINT"
fi

echo "Creating workspace directory at: $WORKSPACE"
echo "Mounting FUSE filesystem at: $MOUNT_POINT"
echo ""

# Start the FUSE filesystem
# Note: We mount "/" as the source so the container sees the host filesystem
# The rules in docker_rules.py control what's accessible

cd "$SCRIPT_DIR"
python3 security_fuse.py / "$MOUNT_POINT" \
    --rules docker_rules.py \
    --allow-other \
    -v &

FUSE_PID=$!
sleep 2

# Check if mount succeeded
if mountpoint -q "$MOUNT_POINT"; then
    echo ""
    echo "FUSE filesystem mounted successfully!"
    echo "FUSE PID: $FUSE_PID"
    echo ""
    echo "The container will have:"
    echo "  - Read-only access to: /bin, /usr/bin, /lib, /usr/lib, etc."
    echo "  - Read-write access to: /workspace (mapped to $WORKSPACE)"
    echo ""
    echo "To unmount: fusermount -u $MOUNT_POINT"
    echo ""

    # Save PID for later cleanup
    echo "$FUSE_PID" > "$SCRIPT_DIR/.fuse_pid"
else
    echo "ERROR: Failed to mount FUSE filesystem"
    kill $FUSE_PID 2>/dev/null || true
    exit 1
fi
