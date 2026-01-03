#!/usr/bin/env python3
"""
Security FUSE Filesystem

A FUSE filesystem that proxies access to an underlying directory with
customizable access control rules.

Usage:
    python3 security_fuse.py <source_dir> <mount_point> [--rules <rules_file>]

Example:
    python3 security_fuse.py /home/user/data /mnt/secure --rules rules.py
"""
from __future__ import annotations

import os
import sys
import errno
import stat
import argparse
import importlib.util
from functools import wraps
from typing import Callable, Optional, Any

from fuse import FUSE, FuseOSError, Operations


class AccessRule:
    """Base class for access control rules."""

    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description

    def check_read(self, path: str, context: dict) -> bool:
        """Return True if read access is allowed."""
        return True

    def check_write(self, path: str, context: dict) -> bool:
        """Return True if write access is allowed."""
        return True

    def check_execute(self, path: str, context: dict) -> bool:
        """Return True if execute access is allowed."""
        return True

    def check_list(self, path: str, context: dict) -> bool:
        """Return True if directory listing is allowed."""
        return True

    def check_create(self, path: str, context: dict) -> bool:
        """Return True if file/dir creation is allowed."""
        return True

    def check_delete(self, path: str, context: dict) -> bool:
        """Return True if deletion is allowed."""
        return True


class RuleEngine:
    """Manages and evaluates access control rules."""

    def __init__(self):
        self.rules: list[AccessRule] = []
        self.verbose = False

    def add_rule(self, rule: AccessRule):
        """Add a rule to the engine."""
        self.rules.append(rule)
        if self.verbose:
            print(f"Added rule: {rule.name} - {rule.description}")

    def check(self, operation: str, path: str, context: dict = None) -> bool:
        """Check if an operation is allowed on a path."""
        context = context or {}
        context['path'] = path
        context['operation'] = operation

        check_method = f"check_{operation}"

        for rule in self.rules:
            checker = getattr(rule, check_method, None)
            if checker and not checker(path, context):
                if self.verbose:
                    print(f"DENIED by {rule.name}: {operation} on {path}")
                return False

        if self.verbose:
            print(f"ALLOWED: {operation} on {path}")
        return True


# ============== Example Rules ==============

class PalindromeRule(AccessRule):
    """
    Allow read access only to files with palindromic paths.
    Allow write access only to files with palindromic paths AND odd length.
    """

    def __init__(self):
        super().__init__(
            "PalindromeRule",
            "Read requires palindromic path; write requires palindromic AND odd length"
        )

    def _is_palindrome(self, path: str) -> bool:
        """Check if the path (filename only) is a palindrome."""
        # Get just the filename without extension for checking
        basename = os.path.basename(path)
        name, _ = os.path.splitext(basename)
        name = name.lower()
        return name == name[::-1]

    def check_read(self, path: str, context: dict) -> bool:
        return self._is_palindrome(path)

    def check_write(self, path: str, context: dict) -> bool:
        basename = os.path.basename(path)
        name, _ = os.path.splitext(basename)
        return self._is_palindrome(path) and len(name) % 2 == 1


class ExtensionWhitelistRule(AccessRule):
    """Only allow access to files with specific extensions."""

    def __init__(self, allowed_extensions: list[str]):
        self.allowed = set(ext.lower().lstrip('.') for ext in allowed_extensions)
        super().__init__(
            "ExtensionWhitelist",
            f"Only allow extensions: {', '.join(self.allowed)}"
        )

    def _check_extension(self, path: str) -> bool:
        if os.path.basename(path).startswith('.'):
            return False
        _, ext = os.path.splitext(path)
        ext = ext.lower().lstrip('.')
        return ext in self.allowed or ext == ''  # Allow directories

    def check_read(self, path: str, context: dict) -> bool:
        return self._check_extension(path)

    def check_write(self, path: str, context: dict) -> bool:
        return self._check_extension(path)


class PathPatternRule(AccessRule):
    """Allow/deny based on path patterns."""

    def __init__(self, allowed_patterns: list[str] = None, denied_patterns: list[str] = None):
        import re
        self.allowed = [re.compile(p) for p in (allowed_patterns or [])]
        self.denied = [re.compile(p) for p in (denied_patterns or [])]
        super().__init__(
            "PathPattern",
            f"Pattern-based access control"
        )

    def _check_patterns(self, path: str) -> bool:
        # Check denied patterns first
        for pattern in self.denied:
            if pattern.search(path):
                return False
        # If we have allowed patterns, path must match at least one
        if self.allowed:
            return any(p.search(path) for p in self.allowed)
        return True

    def check_read(self, path: str, context: dict) -> bool:
        return self._check_patterns(path)

    def check_write(self, path: str, context: dict) -> bool:
        return self._check_patterns(path)


class TimeBasedRule(AccessRule):
    """Only allow writes during certain hours."""

    def __init__(self, start_hour: int = 9, end_hour: int = 17):
        self.start_hour = start_hour
        self.end_hour = end_hour
        super().__init__(
            "TimeBasedRule",
            f"Writes only allowed between {start_hour}:00 and {end_hour}:00"
        )

    def check_write(self, path: str, context: dict) -> bool:
        from datetime import datetime
        hour = datetime.now().hour
        return self.start_hour <= hour < self.end_hour


class FileSizeRule(AccessRule):
    """Limit file sizes for writes."""

    def __init__(self, max_size_bytes: int = 10 * 1024 * 1024):  # 10MB default
        self.max_size = max_size_bytes
        super().__init__(
            "FileSizeRule",
            f"Max file size: {max_size_bytes} bytes"
        )

    def check_write(self, path: str, context: dict) -> bool:
        # Check if there's size info in context
        size = context.get('size', 0)
        return size <= self.max_size


class LambdaRule(AccessRule):
    """Create rules from lambda functions for maximum flexibility."""

    def __init__(self, name: str,
                 read_fn: Callable[[str, dict], bool] = None,
                 write_fn: Callable[[str, dict], bool] = None,
                 execute_fn: Callable[[str, dict], bool] = None,
                 list_fn: Callable[[str, dict], bool] = None,
                 create_fn: Callable[[str, dict], bool] = None,
                 delete_fn: Callable[[str, dict], bool] = None):
        super().__init__(name, "Custom lambda-based rule")
        self._read_fn = read_fn
        self._write_fn = write_fn
        self._execute_fn = execute_fn
        self._list_fn = list_fn
        self._create_fn = create_fn
        self._delete_fn = delete_fn

    def check_read(self, path: str, context: dict) -> bool:
        return self._read_fn(path, context) if self._read_fn else True

    def check_write(self, path: str, context: dict) -> bool:
        return self._write_fn(path, context) if self._write_fn else True

    def check_execute(self, path: str, context: dict) -> bool:
        return self._execute_fn(path, context) if self._execute_fn else True

    def check_list(self, path: str, context: dict) -> bool:
        return self._list_fn(path, context) if self._list_fn else True

    def check_create(self, path: str, context: dict) -> bool:
        return self._create_fn(path, context) if self._create_fn else True

    def check_delete(self, path: str, context: dict) -> bool:
        return self._delete_fn(path, context) if self._delete_fn else True


# ============== FUSE Operations ==============

class SecurityFS(Operations):
    """FUSE filesystem that proxies to a source directory with access control."""

    def __init__(self, source: str, rule_engine: RuleEngine):
        self.source = os.path.abspath(source)
        self.rules = rule_engine
        self.fd_map = {}  # Map FUSE fds to real fds
        self.next_fd = 100

    def _full_path(self, partial: str) -> str:
        """Convert FUSE path to real path."""
        if partial.startswith("/"):
            partial = partial[1:]
        return os.path.join(self.source, partial)

    def _check_or_raise(self, operation: str, path: str, context: dict = None):
        """Check access and raise EACCES if denied."""
        if not self.rules.check(operation, path, context):
            raise FuseOSError(errno.EACCES)

    # Filesystem methods

    def access(self, path: str, mode: int):
        full_path = self._full_path(path)
        if not os.access(full_path, mode):
            raise FuseOSError(errno.EACCES)

    def chmod(self, path: str, mode: int):
        self._check_or_raise('write', path)
        full_path = self._full_path(path)
        return os.chmod(full_path, mode)

    def chown(self, path: str, uid: int, gid: int):
        self._check_or_raise('write', path)
        full_path = self._full_path(path)
        return os.chown(full_path, uid, gid)

    def getattr(self, path: str, fh=None):
        full_path = self._full_path(path)
        try:
            st = os.lstat(full_path)
        except OSError:
            raise FuseOSError(errno.ENOENT)

        return {
            'st_atime': st.st_atime,
            'st_ctime': st.st_ctime,
            'st_gid': st.st_gid,
            'st_mode': st.st_mode,
            'st_mtime': st.st_mtime,
            'st_nlink': st.st_nlink,
            'st_size': st.st_size,
            'st_uid': st.st_uid,
        }

    def readdir(self, path: str, fh):
        self._check_or_raise('list', path)
        full_path = self._full_path(path)

        dirents = ['.', '..']
        if os.path.isdir(full_path):
            dirents.extend(os.listdir(full_path))

        for entry in dirents:
            yield entry

    def readlink(self, path: str):
        self._check_or_raise('read', path)
        full_path = self._full_path(path)
        return os.readlink(full_path)

    def mknod(self, path: str, mode: int, dev):
        self._check_or_raise('create', path)
        full_path = self._full_path(path)
        return os.mknod(full_path, mode, dev)

    def rmdir(self, path: str):
        self._check_or_raise('delete', path)
        full_path = self._full_path(path)
        return os.rmdir(full_path)

    def mkdir(self, path: str, mode: int):
        self._check_or_raise('create', path)
        full_path = self._full_path(path)
        return os.mkdir(full_path, mode)

    def statfs(self, path: str):
        full_path = self._full_path(path)
        stv = os.statvfs(full_path)
        return {
            'f_bsize': stv.f_bsize,
            'f_frsize': stv.f_frsize,
            'f_blocks': stv.f_blocks,
            'f_bfree': stv.f_bfree,
            'f_bavail': stv.f_bavail,
            'f_files': stv.f_files,
            'f_ffree': stv.f_ffree,
            'f_favail': stv.f_favail,
            'f_flag': stv.f_flag,
            'f_namemax': stv.f_namemax
        }

    def unlink(self, path: str):
        self._check_or_raise('delete', path)
        full_path = self._full_path(path)
        return os.unlink(full_path)

    def symlink(self, name: str, target: str):
        self._check_or_raise('create', name)
        full_path = self._full_path(name)
        return os.symlink(target, full_path)

    def rename(self, old: str, new: str):
        self._check_or_raise('delete', old)
        self._check_or_raise('create', new)
        return os.rename(self._full_path(old), self._full_path(new))

    def link(self, target: str, name: str):
        self._check_or_raise('create', name)
        return os.link(self._full_path(target), self._full_path(name))

    def utimens(self, path: str, times=None):
        full_path = self._full_path(path)
        return os.utime(full_path, times)

    # File methods

    def open(self, path: str, flags: int):
        self._check_or_raise('read', path)

        # Check write access if opening for write
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_APPEND):
            self._check_or_raise('write', path)

        full_path = self._full_path(path)
        fd = os.open(full_path, flags)

        # Map to our own fd space
        fuse_fd = self.next_fd
        self.next_fd += 1
        self.fd_map[fuse_fd] = fd

        return fuse_fd

    def create(self, path: str, mode: int, fi=None):
        self._check_or_raise('create', path)
        self._check_or_raise('write', path)

        full_path = self._full_path(path)
        fd = os.open(full_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)

        fuse_fd = self.next_fd
        self.next_fd += 1
        self.fd_map[fuse_fd] = fd

        return fuse_fd

    def read(self, path: str, length: int, offset: int, fh: int):
        self._check_or_raise('read', path)

        real_fd = self.fd_map.get(fh, fh)
        os.lseek(real_fd, offset, os.SEEK_SET)
        return os.read(real_fd, length)

    def write(self, path: str, buf: bytes, offset: int, fh: int):
        self._check_or_raise('write', path, {'size': len(buf)})

        real_fd = self.fd_map.get(fh, fh)
        os.lseek(real_fd, offset, os.SEEK_SET)
        return os.write(real_fd, buf)

    def truncate(self, path: str, length: int, fh=None):
        self._check_or_raise('write', path)
        full_path = self._full_path(path)
        with open(full_path, 'r+') as f:
            f.truncate(length)

    def flush(self, path: str, fh: int):
        real_fd = self.fd_map.get(fh, fh)
        return os.fsync(real_fd)

    def release(self, path: str, fh: int):
        real_fd = self.fd_map.pop(fh, fh)
        return os.close(real_fd)

    def fsync(self, path: str, fdatasync: bool, fh: int):
        real_fd = self.fd_map.get(fh, fh)
        return os.fsync(real_fd)


def load_rules_from_file(filepath: str, engine: RuleEngine):
    """Load custom rules from a Python file."""
    spec = importlib.util.spec_from_file_location("custom_rules", filepath)
    module = importlib.util.module_from_spec(spec)

    # Make rule classes available in the module
    module.AccessRule = AccessRule
    module.LambdaRule = LambdaRule
    module.PalindromeRule = PalindromeRule
    module.ExtensionWhitelistRule = ExtensionWhitelistRule
    module.PathPatternRule = PathPatternRule
    module.TimeBasedRule = TimeBasedRule
    module.FileSizeRule = FileSizeRule
    module.RuleEngine = RuleEngine
    module.engine = engine

    spec.loader.exec_module(module)

    # If module defines get_rules(), call it
    if hasattr(module, 'get_rules'):
        for rule in module.get_rules():
            engine.add_rule(rule)


def main():
    parser = argparse.ArgumentParser(
        description='Security FUSE filesystem with custom access control rules'
    )
    parser.add_argument('source', help='Source directory to proxy')
    parser.add_argument('mountpoint', help='Mount point for the filesystem')
    parser.add_argument('--rules', '-r', help='Python file with custom rules')
    parser.add_argument('--palindrome', '-p', action='store_true',
                        help='Enable palindrome rule (demo)')
    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Print access decisions')
    parser.add_argument('--foreground', '-f', action='store_true',
                        help='Run in foreground')
    parser.add_argument('--allow-other', '-a', action='store_true',
                        help='Allow other users (including Docker) to access mount')

    args = parser.parse_args()

    if not os.path.isdir(args.source):
        print(f"Error: Source directory '{args.source}' does not exist")
        sys.exit(1)

    if not os.path.isdir(args.mountpoint):
        print(f"Error: Mount point '{args.mountpoint}' does not exist")
        sys.exit(1)

    # Create rule engine
    engine = RuleEngine()
    engine.verbose = args.verbose

    # Load custom rules
    if args.rules:
        if not os.path.isfile(args.rules):
            print(f"Error: Rules file '{args.rules}' does not exist")
            sys.exit(1)
        load_rules_from_file(args.rules, engine)

    # Add palindrome demo rule if requested
    if args.palindrome:
        engine.add_rule(PalindromeRule())

    if not engine.rules:
        print("Warning: No access rules configured. All access will be allowed.")

    print(f"Mounting {args.source} at {args.mountpoint}")
    print(f"Active rules: {[r.name for r in engine.rules]}")
    print("Press Ctrl+C to unmount")

    # Create and mount filesystem
    fs = SecurityFS(args.source, engine)
    FUSE(fs, args.mountpoint,
         nothreads=True,
         foreground=args.foreground or True,
         allow_other=args.allow_other)


if __name__ == '__main__':
    main()
