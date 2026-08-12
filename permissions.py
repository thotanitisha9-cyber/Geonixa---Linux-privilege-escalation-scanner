"""
Permissions helper functions for cross-platform and Linux filesystem inspections.
Includes path canonicalization and safe filesystem traversal.
"""

import os
import stat
from typing import Dict, Any, Tuple, Optional, List, Generator, Set

try:
    import pwd
    import grp
    HAS_PWD_GRP = True
except ImportError:
    HAS_PWD_GRP = False

# Virtual / pseudo filesystems to exclude from full filesystem walks
EXCLUDED_FILESYSTEM_DIRS = {"/proc", "/sys", "/dev", "/run", "/var/run"}

def safe_walk(
    top: str,
    exclude_dirs: Optional[Set[str]] = None
) -> Generator[Tuple[str, List[str], List[str]], None, None]:
    """
    Safely traverses directories starting at top.
    Deduplicates symlinked root paths, excludes pseudo filesystems, and catches permission/OS errors cleanly.
    """
    if exclude_dirs is None:
        exclude_dirs = EXCLUDED_FILESYSTEM_DIRS

    try:
        real_top = os.path.realpath(top)
    except (OSError, PermissionError, FileNotFoundError):
        return

    if any(real_top == ex or real_top.startswith(ex + "/") for ex in exclude_dirs):
        return

    try:
        for root, dirs, files in os.walk(top, followlinks=False):
            # Exclude subdirectories matching exclusion list or pseudo filesystems
            dirs_to_keep = []
            for d in dirs:
                full_dir = os.path.join(root, d)
                try:
                    real_dir = os.path.realpath(full_dir)
                    if not any(real_dir == ex or real_dir.startswith(ex + "/") for ex in exclude_dirs):
                        dirs_to_keep.append(d)
                except (OSError, PermissionError):
                    continue
            dirs[:] = dirs_to_keep

            yield root, dirs, files
    except (PermissionError, OSError, FileNotFoundError):
        return

def get_file_mode(filepath: str) -> Optional[int]:
    """Safely retrieves file mode stat bits without following symlinks."""
    try:
        st = os.lstat(filepath)
        return st.st_mode
    except (OSError, PermissionError, FileNotFoundError):
        return None

def get_file_owner_group(filepath: str) -> Tuple[str, str]:
    """Retrieves owner username and group name for a file path."""
    try:
        st = os.lstat(filepath)
        uid = st.st_uid
        gid = st.st_gid
        
        if HAS_PWD_GRP:
            try:
                owner = pwd.getpwuid(uid).pw_name
            except KeyError:
                owner = str(uid)
            try:
                group = grp.getgrgid(gid).gr_name
            except KeyError:
                group = str(gid)
            return owner, group
        else:
            return str(uid), str(gid)
    except (OSError, PermissionError, FileNotFoundError):
        return "unknown", "unknown"

def get_octal_permissions(filepath: str) -> str:
    """Returns permissions as octal string (e.g. '0755', '4755')."""
    mode = get_file_mode(filepath)
    if mode is None:
        return "unknown"
    return oct(stat.S_IMODE(mode))

def is_suid(filepath: str) -> bool:
    """Checks if file has SUID bit set."""
    mode = get_file_mode(filepath)
    if mode is None:
        return False
    return bool(mode & stat.S_ISUID)

def is_sgid(filepath: str) -> bool:
    """Checks if file/directory has SGID bit set."""
    mode = get_file_mode(filepath)
    if mode is None:
        return False
    return bool(mode & stat.S_ISGID)

def is_sgid_executable(filepath: str) -> bool:
    """
    Checks if path is a regular file with SGID bit set AND has at least one executable permission bit set.
    """
    try:
        st = os.lstat(filepath)
        mode = st.st_mode
        is_regular = stat.S_ISREG(mode)
        has_sgid = bool(mode & stat.S_ISGID)
        is_executable = bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        return is_regular and has_sgid and is_executable
    except (OSError, PermissionError, FileNotFoundError):
        return False

def is_sgid_directory(filepath: str) -> bool:
    """Checks if path is a directory with SGID bit set."""
    try:
        st = os.lstat(filepath)
        mode = st.st_mode
        return stat.S_ISDIR(mode) and bool(mode & stat.S_ISGID)
    except (OSError, PermissionError, FileNotFoundError):
        return False

def is_sgid_non_executable_file(filepath: str) -> bool:
    """Checks if path is a regular file with SGID bit set but NO executable permission bits set."""
    try:
        st = os.lstat(filepath)
        mode = st.st_mode
        is_regular = stat.S_ISREG(mode)
        has_sgid = bool(mode & stat.S_ISGID)
        is_executable = bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        return is_regular and has_sgid and not is_executable
    except (OSError, PermissionError, FileNotFoundError):
        return False

def is_world_writable(filepath: str) -> bool:
    """Checks if file/directory is world writable."""
    mode = get_file_mode(filepath)
    if mode is None:
        return False
    return bool(mode & stat.S_IWOTH)

def is_world_readable(filepath: str) -> bool:
    """Checks if file/directory is world readable."""
    mode = get_file_mode(filepath)
    if mode is None:
        return False
    return bool(mode & stat.S_IROTH)

def is_group_writable(filepath: str) -> bool:
    """Checks if file/directory is group writable."""
    mode = get_file_mode(filepath)
    if mode is None:
        return False
    return bool(mode & stat.S_IWGRP)

def is_current_user_writable(filepath: str) -> bool:
    """
    Determines whether current user context can write to target path.
    If scanner runs as root (euid == 0), checks actual file permission bits and ownership
    to determine if an unprivileged user can write to the path, rather than relying
    on root's universal access in os.access().
    """
    try:
        euid = getattr(os, "geteuid", lambda: -1)()
        if euid == 0:
            st = os.lstat(filepath)
            mode = st.st_mode
            # World-writable bit set: any user can write
            if bool(mode & stat.S_IWOTH):
                return True
            # User-writable by a non-root owner
            if st.st_uid != 0 and bool(mode & stat.S_IWUSR):
                return True
            # Group-writable by a non-root group
            if st.st_gid != 0 and bool(mode & stat.S_IWGRP):
                return True
            return False
        else:
            return os.access(filepath, os.W_OK)
    except (OSError, PermissionError, FileNotFoundError):
        return False
