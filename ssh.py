"""
SSH Security Configuration Check Module.
Inspects sshd_config, sshd_config.d snippets, and user ~/.ssh/ directory/key permissions.
Never displays or logs private key or authorized key contents.
"""

import os
import glob
from typing import List
from checks import BaseCheck, Finding
from utils.permissions import (
    is_world_readable,
    is_world_writable,
    is_group_writable,
    is_current_user_writable,
    get_file_owner_group,
    get_octal_permissions
)

class SshCheck(BaseCheck):
    category = "SSH Security"

    def run(self) -> List[Finding]:
        findings = []

        # 1. SSH Daemon Configuration Audit
        sshd_configs = []
        if os.path.exists("/etc/ssh/sshd_config"):
            sshd_configs.append("/etc/ssh/sshd_config")

        if os.path.exists("/etc/ssh/sshd_config.d") and os.path.isdir("/etc/ssh/sshd_config.d"):
            try:
                for f in os.listdir("/etc/ssh/sshd_config.d"):
                    if f.endswith(".conf"):
                        sshd_configs.append(os.path.join("/etc/ssh/sshd_config.d", f))
            except (OSError, PermissionError):
                pass

        root_login_yes = False
        password_auth_yes = True

        for cfg_file in sshd_configs:
            try:
                with open(cfg_file, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("#") or not line:
                            continue
                        parts = line.split()
                        if len(parts) >= 2:
                            key = parts[0].lower()
                            val = parts[1].lower()
                            if key == "permitrootlogin" and val in ["yes", "without-password", "prohibit-password"]:
                                if val == "yes":
                                    root_login_yes = True
                            elif key == "passwordauthentication" and val == "no":
                                password_auth_yes = False
            except Exception:
                pass

        if root_login_yes:
            findings.append(
                Finding(
                    finding_id="SSH-001",
                    category=self.category,
                    severity="MEDIUM",
                    title="Direct SSH Root Login Configured",
                    description="SSH daemon configuration permits direct root login over SSH ('PermitRootLogin yes').",
                    affected_resource="/etc/ssh/sshd_config",
                    evidence="PermitRootLogin yes",
                    recommendation="Set 'PermitRootLogin no' or 'prohibit-password' in SSH daemon configuration."
                )
            )

        if password_auth_yes:
            findings.append(
                Finding(
                    finding_id="SSH-002",
                    category=self.category,
                    severity="LOW",
                    title="SSH Password Authentication Enabled",
                    description="SSH daemon permits password-based authentication. Configuration review is recommended.",
                    affected_resource="SSH Daemon Configuration",
                    evidence="PasswordAuthentication yes",
                    recommendation="Consider enforcing SSH public key authentication and disabling password auth where appropriate."
                )
            )

        # 2. User ~/.ssh/ Directory and Key Permissions
        home_dir = os.path.expanduser("~")
        ssh_dir = os.path.join(home_dir, ".ssh")

        if os.path.exists(ssh_dir):
            if is_world_readable(ssh_dir) or is_world_writable(ssh_dir) or is_group_writable(ssh_dir):
                owner, group = get_file_owner_group(ssh_dir)
                perms = get_octal_permissions(ssh_dir)
                findings.append(
                    Finding(
                        finding_id="SSH-003",
                        category=self.category,
                        severity="MEDIUM",
                        title="Insecure Permissions on ~/.ssh Directory",
                        description="User SSH directory permissions are too broad.",
                        affected_resource=ssh_dir,
                        evidence=f"Owner: {owner}, Group: {group}, Permissions: {perms}",
                        recommendation="Restrict SSH directory permissions (`chmod 700 ~/.ssh`)."
                    )
                )

            # Inspect keys (id_rsa, id_dsa, id_ecdsa, id_ed25519, authorized_keys)
            try:
                for item in os.listdir(ssh_dir):
                    fp = os.path.join(ssh_dir, item)
                    if not os.path.isfile(fp):
                        continue

                    owner, group = get_file_owner_group(fp)
                    perms = get_octal_permissions(fp)

                    if item == "authorized_keys":
                        if is_world_writable(fp) or is_group_writable(fp):
                            findings.append(
                                Finding(
                                    finding_id="SSH-004",
                                    category=self.category,
                                    severity="HIGH",
                                    title="Insecure Permissions on authorized_keys File",
                                    description="authorized_keys file is writable by group or world context.",
                                    affected_resource=fp,
                                    evidence=f"Owner: {owner}, Group: {group}, Perms: {perms} (Content: [REDACTED])",
                                    recommendation="Restrict authorized_keys file permissions (`chmod 600 ~/.ssh/authorized_keys`)."
                                )
                            )
                    elif not item.endswith(".pub") and item != "known_hosts":
                        if is_world_readable(fp) or is_group_writable(fp):
                            findings.append(
                                Finding(
                                    finding_id="SSH-005",
                                    category=self.category,
                                    severity="HIGH",
                                    title="World-Readable or Writable SSH Private Key Detected",
                                    description="An SSH private key file has excessively broad access permissions.",
                                    affected_resource=fp,
                                    evidence=f"File: {item}, Owner: {owner}, Group: {group}, Perms: {perms} (Key Material: [REDACTED])",
                                    recommendation="Restrict SSH private key permissions immediately (`chmod 600 ~/.ssh/id_*`)."
                                )
                            )
            except (OSError, PermissionError):
                pass

        if not findings:
            findings.append(
                Finding(
                    finding_id="SSH-OK",
                    category=self.category,
                    severity="INFO",
                    title="SSH Audit Completed",
                    description="SSH daemon settings and user SSH directory permissions appear standard.",
                    affected_resource="SSH Configuration",
                    recommendation="Ensure key-based authentication is preferred."
                )
            )

        return findings
