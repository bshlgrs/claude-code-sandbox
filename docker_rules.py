"""
Docker container access rules.

Provides:
- Read-only access to system binaries (/bin, /usr/bin, /lib, etc.)
- Read+write access to /workspace
- Denies access to sensitive system files
"""

import os


class DockerAccessRule(AccessRule):
    """
    Access control for Docker containers:
    - READ+WRITE: /workspace
    - READ-ONLY: /bin, /usr/bin, /usr/lib, /lib, /lib64, /usr/share, /usr/local
    - DENIED: everything else (especially /etc/shadow, /etc/passwd, etc.)
    """

    def __init__(self, workspace_path: str = "/workspace"):
        super().__init__(
            "DockerAccess",
            f"Write to {workspace_path}, read-only system binaries"
        )
        self.workspace = workspace_path

        # Directories that should be readable (system binaries and libraries)
        self.readable_prefixes = [
            "/bin",
            "/usr/bin",
            "/usr/lib",
            "/usr/lib64",
            "/usr/share",
            "/usr/local",
            "/lib",
            "/lib64",
            "/lib32",
            "/sbin",
            "/usr/sbin",
            "/opt",
            # For Claude Code (nvm-installed node and claude)
            "/home/buck/.nvm",
            "/home/buck/.claude",
            "/home/buck/.npm",
        ]

        # Sensitive paths that should never be accessible
        self.denied_paths = [
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/root/.ssh",
            "/root/.bash_history",
            "/root/.gnupg",
        ]

        # Paths that are ok to read (basic system config)
        self.allowed_etc = [
            "/etc/passwd",
            "/etc/group",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/localtime",
            "/etc/timezone",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/alternatives",
            "/etc/environment",
            "/etc/profile",
            "/etc/bash.bashrc",
        ]

    def _is_workspace(self, path: str) -> bool:
        """Check if path is in workspace."""
        return path == self.workspace or path.startswith(self.workspace + "/")

    def _is_denied(self, path: str) -> bool:
        """Check if path is explicitly denied."""
        for denied in self.denied_paths:
            if path == denied or path.startswith(denied + "/"):
                return True
        return False

    def _is_readable_system(self, path: str) -> bool:
        """Check if path is a readable system path."""
        # Check readable prefixes
        for prefix in self.readable_prefixes:
            if path == prefix or path.startswith(prefix + "/"):
                return True

        # Check allowed /etc paths
        for allowed in self.allowed_etc:
            if path == allowed or path.startswith(allowed + "/"):
                return True

        # Allow root directory listing
        if path == "/":
            return True

        return False

    def check_read(self, path: str, context: dict) -> bool:
        if self._is_denied(path):
            print(f"  DENIED (sensitive): {path}")
            return False

        if self._is_workspace(path):
            return True

        if self._is_readable_system(path):
            return True

        print(f"  READ DENIED (not in allowed paths): {path}")
        return False

    def check_write(self, path: str, context: dict) -> bool:
        if self._is_workspace(path):
            return True

        print(f"  WRITE DENIED (not in workspace): {path}")
        return False

    def check_create(self, path: str, context: dict) -> bool:
        return self.check_write(path, context)

    def check_delete(self, path: str, context: dict) -> bool:
        return self.check_write(path, context)

    def check_list(self, path: str, context: dict) -> bool:
        # Allow listing root, workspace, and readable system dirs
        if path == "/":
            return True
        return self.check_read(path, context)

    def check_execute(self, path: str, context: dict) -> bool:
        # Allow executing binaries in readable paths
        return self.check_read(path, context)


def get_rules():
    # The workspace is at /home/buck/fuse-security/workspace on the host
    # Since we mount "/" through FUSE, this path is preserved
    import os
    script_dir = os.path.dirname(os.path.abspath(__file__))
    workspace = os.path.join(script_dir, "workspace")
    return [DockerAccessRule(workspace)]
