# Linux Privilege Escalation Enumeration Scanner (v1.1.0)

A professional, non-exploitative Python 3 CLI security auditing tool designed to inspect Linux environments for misconfigurations, permission risks, SUID/SGID binaries, capabilities, sudo rights, cron jobs, sensitive file locations, and network exposures.

---

## 🛡️ Security Model & Non-Exploitation Policy

This tool operates **strictly as an enumeration and auditing scanner**.

It explicitly **DOES NOT**:
- Exploit SUID binaries, sudo rules, or configuration flaws.
- Attempt automatic root privilege escalation.
- Perform password cracking or credential dumping.
- Extract private SSH keys or steal API tokens.
- Execute discovered privileged binaries or arbitrary commands.
- Modify permissions, cron jobs, services, or system configuration files.
- Establish persistence or disable security controls.

All subprocess calls use explicit argument lists with `shell=False`. Secrets and credentials detected in configuration files or process environments are strictly redacted as `[REDACTED]`.

---

## 🌟 Key Features & Check Modules

The scanner includes 16 modular security checks:

- **System Information (`--system`)**: Collects OS distribution, kernel version, hostname, uptime, user/UID/GID, and default shell.
- **User Enumeration (`--users`)**: Scans `/etc/passwd` for UID 0 root equivalents and interactive shell accounts.
- **Group Enumeration (`--groups`)**: Audits membership in high-risk security groups (`sudo`, `wheel`, `docker`, `lxd`, `lxc`, `disk`, `shadow`, `libvirt`, `adm`).
- **Sudo Rights (`--sudo`)**: Safely inspects non-interactive sudo permissions (`sudo -n -l`). Distinguishes `NOPASSWD` rules, broad administrative rules, and specific restricted rules.
- **SUID Detection (`--suid`)**: Safely traverses Linux filesystems (skipping `/proc`, `/sys`, `/dev`, `/run`) for SUID binaries with conservative risk classification.
- **SGID Detection (`--sgid`)**: Traverses system execution paths for SGID binaries.
- **File Permissions (`--permissions`)**: Audits `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/`, and `/etc/crontab`.
- **World-Writable Locations (`--writable`)**: Contextual detection of world-writable directories and files, filtering standard sticky bit `/tmp`.
- **Cron Jobs (`--cron`)**: Audits `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.*`, and user crontabs for insecure permissions on job files AND referenced executable scripts.
- **Linux Capabilities (`--capabilities`)**: Enumerates binary capabilities using `getcap` with conservative severity metrics.
- **Processes (`--processes`)**: Inspects running processes via `/proc` or `ps` and highlights root process context.
- **Services (`--services`)**: Enumerates active systemd/SysV services and inspects service executable write permissions.
- **PATH Security (`--path`)**: Determines whether the **current user can actually write** to each PATH directory, detecting `.`, relative paths, or missing paths.
- **SSH Security (`--ssh`)**: Audits `sshd_config` (`PermitRootLogin`, `PasswordAuthentication`) and user `~/.ssh/` key permissions (redacting secret contents).
- **Sensitive Configurations (`--sensitive`)**: Detects readable/writable `.env`, `*.conf`, `*.yaml`, `*.ini` files and sensitive environment variables (`[REDACTED]`).
- **Network Enumeration (`--network`)**: Passive enumeration of listening TCP/UDP sockets (`ss` / `netstat`) and local interface IPs.

---

## 🏗️ Project Architecture

```text
linux-privesc-scanner/
├── scanner.py
├── checks/
│   ├── __init__.py
│   ├── capabilities.py
│   ├── cron.py
│   ├── groups.py
│   ├── network.py
│   ├── path.py
│   ├── permissions.py
│   ├── processes.py
│   ├── sensitive.py
│   ├── services.py
│   ├── sgid.py
│   ├── ssh.py
│   ├── sudo.py
│   ├── suid.py
│   ├── system.py
│   ├── users.py
│   └── writable.py
├── utils/
│   ├── __init__.py
│   ├── logger.py
│   ├── output.py
│   ├── permissions.py
│   └── system.py
├── tests/
│   └── test_scanner.py
├── examples/
│   ├── sample_report.txt
│   └── sample_report.json
├── README.md
├── requirements.txt
├── LICENSE
└── .gitignore
```

---

## 🚀 Installation & Requirements

- **Operating System**: Linux (Ubuntu, Debian, Kali, Fedora, Rocky, AlmaLinux) or cross-platform test fallback.
- **Python**: Python 3.7+ (Zero mandatory runtime dependencies; standard library focused).

```bash
git clone https://github.com/your-repo/linux-privesc-scanner.git
cd linux-privesc-scanner
pip install -r requirements.txt  # Optional: for running unit tests via pytest
```

---

## 🛠️ CLI Usage & Options

```bash
# List available security check modules
python3 scanner.py --list-checks

# Run full security audit scan
python3 scanner.py --full

# Save plain text report
python3 scanner.py --full --output reports/final_report.txt

# Save machine-readable JSON report
python3 scanner.py --full --json reports/final_report.json

# Run specific modules
python3 scanner.py --sudo --suid --permissions --path

# Quiet mode (suppress terminal progress, generate file reports)
python3 scanner.py --full --quiet --output report.txt --json report.json

# Display help menu
python3 scanner.py --help

# Display version
python3 scanner.py --version
```

---

## 📊 Sample Terminal Output

```text
===============================================================
 Linux Privilege Escalation Enumeration Scanner
 Version: 1.1.0 (Non-Exploitative Security Audit Tool)
===============================================================
[+] Target: ubuntu-security-audit
[+] User: student (UID 1000)
[+] Executing checks...

[OK] System
[OK] Users
[OK] Groups
[OK] Sudo
[OK] Suid
[OK] Sgid
[OK] Permissions
[OK] Writable
[OK] Cron
[OK] Capabilities
[OK] Processes
[OK] Services
[OK] Path
[OK] Ssh
[OK] Sensitive
[OK] Network

[HIGH] Current User Writable Directory Included in PATH (PATH-002)
  Category    : PATH Security
  Resource    : PATH Directory Entries
  Description : One or more directories in execution PATH are writable by the current user context.
  Evidence    : /home/student/bin (Owner: student, Group: student, Perms: 0o755)
  Remediation : Remove user write privileges on PATH directories (`chmod 755 <dir>`).

===============================================================
 Scan Summary
===============================================================
 Total Findings : 4
 - HIGH         : 1
 - MEDIUM       : 1
 - LOW          : 1
 - INFO         : 1
---------------------------------------------------------------
 Modules Ran    : 16 / 16
 Duration       : 2.14 seconds
===============================================================
```

---

## 🧪 Automated Testing

Run the comprehensive unit test suite:

```bash
python3 -m unittest discover -s tests -v
```

or via `pytest`:

```bash
pytest tests/
```

---

## ⚖️ License

Distributed under the MIT License. See `LICENSE` for details.
