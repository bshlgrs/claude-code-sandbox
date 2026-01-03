# Minimal container that uses host binaries through FUSE mount
FROM alpine:latest

# Install netcat for the sandbox-allow-domain command
RUN apk add --no-cache netcat-openbsd

# Copy the domain allow command
COPY sandbox-allow-domain /usr/local/bin/
RUN chmod +x /usr/local/bin/sandbox-allow-domain

# The container will mount the FUSE-filtered host filesystem
# giving it access to host binaries but restricted by our rules

WORKDIR /workspace

# Default command
CMD ["/bin/sh"]
