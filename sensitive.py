"""
Sensitive Configuration File & Environment Variables Check Module.
Scans priority directories for sensitive configuration files and checks environment variables.
Never outputs or logs secret values; all secret contents are reported as [REDACTED].
"""

import os
from typing import List
from checks import BaseCheck, Finding
from utils.permissions import (
    is_world_readable,
    is_current_user_writable,
    safe_walk,
    get_file_owner_group,
    get_octal_permissions
)

SENSITIVE_PATTERNS = [".env", "*.config", "*.conf", "*.ini", "*.yaml", "*.yml", "wp-config.php", "config.json"]
SEARCH_LOCATIONS = ["/etc", "/opt", "/srv", "/var/www", "/home"]

SENSITIVE_ENV_KEYWORDS = [
    "PASSWORD", "PASS", "TOKEN", "SECRET", "API_KEY", "AUTH",
    "DATABASE_URL", "AWS_ACCESS_KEY", "PRIVATE_KEY"
]

class SensitiveCheck(BaseCheck):
    category = "Sensitive Configuration"

    def run(self) -> List[Finding]:
        findings = []
        found_config_files = []

        # 1. Configuration File Audit
        for base in SEARCH_LOCATIONS:
            if not os.path.exists(base):
                continue
            for root, _, files in safe_walk(base):
                for filename in files:
                    lower = filename.lower()
                    if lower == ".env" or lower in SENSITIVE_PATTERNS or any(lower.endswith(ext.replace("*", "")) for ext in SENSITIVE_PATTERNS if "*" in ext):
                        filepath = os.path.join(root, filename)
                        if is_world_readable(filepath) or is_current_user_writable(filepath):
                            owner, group = get_file_owner_group(filepath)
                            perms = get_octal_permissions(filepath)
                            found_config_files.append(f"{filepath} (Owner: {owner}, Group: {group}, Perms: {perms})")
                            if len(found_config_files) >= 20:
                                break
                if len(found_config_files) >= 20:
                    break

        if found_config_files:
            findings.append(
                Finding(
                    finding_id="SENS-001",
                    category=self.category,
                    severity="MEDIUM",
                    title="Accessible Sensitive Configuration Files Detected",
                    description="Identified application configuration files containing potential secrets that are readable or writable by non-root contexts.",
                    affected_resource="Configuration Files",
                    evidence="\n".join(found_config_files[:10]) + "\n[File Content: REDACTED]",
                    recommendation="Restrict permissions on credential & configuration files (`chmod 600` or `chmod 640`)."
                )
            )

        # 2. Environment Variable Audit (Names only, Values ALWAYS Redacted)
        sensitive_env_keys = []
        for env_key in os.environ.keys():
            key_upper = env_key.upper()
            if any(kw in key_upper for kw in SENSITIVE_ENV_KEYWORDS):
                sensitive_env_keys.append(env_key)

        if sensitive_env_keys:
            findings.append(
                Finding(
                    finding_id="SENS-002",
                    category=self.category,
                    severity="LOW",
                    title="Sensitive Environment Variable Names Identified",
                    description="Identified environment variables likely holding sensitive tokens, keys, or passwords.",
                    affected_resource="Process Environment",
                    evidence=f"Variable Names: {', '.join(sensitive_env_keys[:10])} (Values: [REDACTED])",
                    recommendation="Avoid storing credentials in persistent process environment variables where accessible by child processes."
                )
            )

        if not found_config_files and not sensitive_env_keys:
            findings.append(
                Finding(
                    finding_id="SENS-OK",
                    category=self.category,
                    severity="INFO",
                    title="Sensitive Configuration Audit Completed",
                    description="No exposed configuration files or sensitive environment variables detected.",
                    affected_resource="Configuration Paths",
                    recommendation="Maintain strict file permissions on application secret files."
                )
            )

        return findings
