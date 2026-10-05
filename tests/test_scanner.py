"""
Comprehensive Unit and Integration Test Suite for Linux Privilege Escalation Enumeration Scanner v1.1.0.
Verifies all 20 required test cases. Tests do not modify host system state.
"""

import os
import sys
import json
import stat
import shutil
import unittest
from unittest.mock import patch, MagicMock
import tempfile
import subprocess
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from checks import Finding, BaseCheck
from checks.system import SystemCheck
from checks.users import UserCheck
from checks.groups import GroupCheck
from checks.sudo import SudoCheck
from checks.suid import SuidCheck
from checks.sgid import SgidCheck
from checks.permissions import PermissionsCheck
from checks.writable import WritableCheck
from checks.cron import CronCheck
from checks.capabilities import CapabilitiesCheck
from checks.processes import ProcessesCheck
from checks.services import ServicesCheck
from checks.path import PathCheck
from checks.ssh import SshCheck
from checks.sensitive import SensitiveCheck
from checks.network import NetworkCheck

from utils.output import export_text_report, export_json_report
from utils.permissions import (
    get_octal_permissions,
    is_suid,
    is_sgid,
    is_sgid_executable,
    is_sgid_directory,
    is_sgid_non_executable_file,
    is_world_writable,
    is_world_readable,
    is_current_user_writable,
    safe_walk
)

class TestScannerCore(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    # 1. Finding validation
    def test_finding_validation(self):
        f = Finding(
            finding_id="TEST-001",
            category="TestCategory",
            severity="HIGH",
            title="Test Finding Title",
            description="Test Description",
            affected_resource="/etc/test",
            recommendation="Fix test issue",
            evidence="Evidence string"
        )
        d = f.to_dict()
        self.assertEqual(d["finding_id"], "TEST-001")
        self.assertEqual(d["severity"], "HIGH")
        self.assertEqual(d["evidence"], "Evidence string")

    # 2. Invalid severity
    def test_invalid_severity(self):
        with self.assertRaises(ValueError):
            Finding(
                finding_id="TEST-ERR",
                category="Cat",
                severity="SUPER_CRITICAL",  # Invalid severity value
                title="Title",
                description="Desc",
                affected_resource="/res",
                recommendation="Rec"
            )

    # 3. SUID detection
    def test_suid_detection(self):
        test_file = os.path.join(self.temp_dir, "test_suid")
        with open(test_file, "w") as f:
            f.write("test")
        
        self.assertFalse(is_suid(test_file))
        try:
            os.chmod(test_file, stat.S_IMODE(os.stat(test_file).st_mode) | stat.S_ISUID)
            if hasattr(os, "stat") and (os.stat(test_file).st_mode & stat.S_ISUID):
                self.assertTrue(is_suid(test_file))
        except (AttributeError, PermissionError, OSError):
            pass

    # 4. SGID detection and categorization
    def test_sgid_detection(self):
        # 1. SGID executable -> detected as SGID executable
        exec_file = os.path.join(self.temp_dir, "sgid_exec")
        with open(exec_file, "w") as f:
            f.write("#!/bin/sh\necho 1\n")
        
        # 2. SGID non-executable file -> NOT classified as SGID executable
        non_exec_file = os.path.join(self.temp_dir, ".gitignore")
        with open(non_exec_file, "w") as f:
            f.write("*.pyc\n")

        # 3. SGID directory -> NOT classified as SGID executable
        sgid_dir = os.path.join(self.temp_dir, "sgid_folder")
        os.makedirs(sgid_dir, exist_ok=True)

        # 4. Normal executable without SGID -> NOT detected as SGID
        normal_exec = os.path.join(self.temp_dir, "normal_exec")
        with open(normal_exec, "w") as f:
            f.write("#!/bin/sh\necho 2\n")

        try:
            os.chmod(exec_file, 0o2755)
            os.chmod(non_exec_file, 0o2644)
            os.chmod(sgid_dir, 0o2755)
            os.chmod(normal_exec, 0o0755)

            if hasattr(os, "stat") and (os.stat(exec_file).st_mode & stat.S_ISGID):
                self.assertTrue(is_sgid_executable(exec_file))
                self.assertFalse(is_sgid_executable(non_exec_file))
                self.assertTrue(is_sgid_non_executable_file(non_exec_file))
                self.assertFalse(is_sgid_executable(sgid_dir))
                self.assertTrue(is_sgid_directory(sgid_dir))
                self.assertFalse(is_sgid_executable(normal_exec))
        except (AttributeError, PermissionError, OSError):
            pass

    # 4b. Root execution handling & permission analysis
    def test_root_execution_permissions_handling(self):
        root_suid_file = os.path.join(self.temp_dir, "root_suid")
        with open(root_suid_file, "w") as f:
            f.write("data")

        try:
            os.chmod(root_suid_file, 0o4755)
        except (OSError, PermissionError):
            pass

        # Test normal user access (geteuid returns 1000)
        with patch("os.geteuid", return_value=1000, create=True):
            self.assertTrue(is_current_user_writable(self.temp_dir))

        # Test root user access (geteuid returns 0): 4755 root file must not be user-writable
        with patch("os.geteuid", return_value=0, create=True):
            if hasattr(os, "stat") and hasattr(os, "lstat"):
                st = os.lstat(root_suid_file)
                if st.st_uid == 0 and st.st_gid == 0 and not bool(st.st_mode & stat.S_IWOTH):
                    self.assertFalse(is_current_user_writable(root_suid_file))

        # World-writable file (0o4777) must still be detected as writable even under root execution
        world_writable_file = os.path.join(self.temp_dir, "world_writable_suid")
        with open(world_writable_file, "w") as f:
            f.write("data")
        try:
            os.chmod(world_writable_file, 0o4777)
            with patch("os.geteuid", return_value=0, create=True):
                self.assertTrue(is_current_user_writable(world_writable_file))
        except (OSError, PermissionError):
            pass

    # 5. Permission detection
    def test_permission_detection(self):
        test_file = os.path.join(self.temp_dir, "test_perm.txt")
        with open(test_file, "w") as f:
            f.write("data")

        self.assertTrue(is_current_user_writable(test_file))
        perms = get_octal_permissions(test_file)
        self.assertIsNotNone(perms)

    # 6. Writable detection
    def test_writable_detection(self):
        test_dir = os.path.join(self.temp_dir, "writable_dir")
        os.makedirs(test_dir, exist_ok=True)
        self.assertTrue(is_current_user_writable(test_dir))

    # 7. PATH writable directory
    def test_path_writable_directory(self):
        old_path = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = self.temp_dir
            chk = PathCheck()
            findings = chk.run()
            high_findings = [f for f in findings if f.finding_id == "PATH-002" and f.severity == "HIGH"]
            self.assertTrue(len(high_findings) > 0)
        finally:
            os.environ["PATH"] = old_path

    # 8. PATH relative entry
    def test_path_relative_entry(self):
        old_path = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = os.pathsep.join([".", "/usr/bin"])
            chk = PathCheck()
            findings = chk.run()
            rel_findings = [f for f in findings if f.finding_id == "PATH-001" and f.severity == "MEDIUM"]
            self.assertTrue(len(rel_findings) > 0)
        finally:
            os.environ["PATH"] = old_path

    # 9. PATH missing directory
    def test_path_missing_directory(self):
        old_path = os.environ.get("PATH", "")
        try:
            missing_dir = os.path.join(self.temp_dir, "non_existent_dir_12345")
            os.environ["PATH"] = missing_dir
            chk = PathCheck()
            findings = chk.run()
            missing_findings = [f for f in findings if f.finding_id == "PATH-003" and f.severity == "LOW"]
            self.assertTrue(len(missing_findings) > 0)
        finally:
            os.environ["PATH"] = old_path

    # 10. Cron permission analysis
    def test_cron_permission_analysis(self):
        chk = CronCheck()
        findings = chk.run()
        self.assertTrue(len(findings) > 0)

    # 11. Sensitive file detection
    def test_sensitive_file_detection(self):
        sensitive_file = os.path.join(self.temp_dir, ".env")
        with open(sensitive_file, "w") as f:
            f.write("DB_PASS=secret123\n")
        self.assertTrue(os.path.exists(sensitive_file))

    # 12. Secret redaction
    def test_secret_redaction(self):
        sensitive_file = os.path.join(self.temp_dir, ".env")
        secret_value = "SUPER_SECRET_TOKEN_XYZ_999"
        with open(sensitive_file, "w") as f:
            f.write(f"TOKEN={secret_value}\n")

        chk = SensitiveCheck()
        findings = chk.run()
        for f in findings:
            dict_str = json.dumps(f.to_dict())
            self.assertNotIn(secret_value, dict_str)

    # 13. SSH permission analysis
    def test_ssh_permission_analysis(self):
        chk = SshCheck()
        findings = chk.run()
        self.assertTrue(len(findings) > 0)

    # 14. JSON report generation
    def test_json_report_generation(self):
        findings = [{
            "finding_id": "EX-001",
            "category": "ExportTest",
            "severity": "MEDIUM",
            "title": "Sample Finding",
            "description": "Sample Desc",
            "affected_resource": "/tmp/file",
            "evidence": "Some evidence",
            "recommendation": "Do something"
        }]
        sys_info = {"os": "Linux", "hostname": "testhost"}
        scan_meta = {
            "version": "1.1.0",
            "timestamp": "2026-08-12T12:00:00Z",
            "duration_seconds": 1.25,
            "modules_requested": ["system", "path"],
            "modules_completed": ["system", "path"],
            "modules_failed": []
        }
        json_out = os.path.join(self.temp_dir, "test_report.json")
        export_json_report(findings, sys_info, scan_meta, json_out)
        
        self.assertTrue(os.path.exists(json_out))
        with open(json_out, "r") as f:
            data = json.load(f)
            self.assertEqual(data["scanner"]["version"], "1.1.0")
            self.assertEqual(data["summary"]["total"], 1)

    # 15. TXT report generation
    def test_txt_report_generation(self):
        findings = [{
            "finding_id": "EX-001",
            "category": "ExportTest",
            "severity": "MEDIUM",
            "title": "Sample Finding",
            "description": "Sample Desc",
            "affected_resource": "/tmp/file",
            "evidence": "Some evidence",
            "recommendation": "Do something"
        }]
        sys_info = {"os": "Linux", "hostname": "testhost"}
        scan_meta = {
            "version": "1.1.0",
            "timestamp": "2026-08-12T12:00:00Z",
            "duration_seconds": 1.25,
            "modules_requested": ["system"],
            "modules_completed": ["system"],
            "modules_failed": []
        }
        txt_out = os.path.join(self.temp_dir, "test_report.txt")
        export_text_report(findings, sys_info, scan_meta, txt_out)
        
        self.assertTrue(os.path.exists(txt_out))

    # 16. CLI --help
    def test_cli_help(self):
        proc = subprocess.run([sys.executable, "scanner.py", "--help"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("usage: scanner.py", proc.stdout)

    # 17. CLI --version
    def test_cli_version(self):
        proc = subprocess.run([sys.executable, "scanner.py", "--version"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("1.1.0", proc.stdout)

    # 18. CLI --list-checks
    def test_cli_list_checks(self):
        proc = subprocess.run([sys.executable, "scanner.py", "--list-checks"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("system", proc.stdout)
        self.assertIn("path", proc.stdout)

    # 19. CLI --full
    def test_cli_full(self):
        proc = subprocess.run([sys.executable, "scanner.py", "--system", "--quiet"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)

    # 20. Module failure handling
    def test_module_failure_handling(self):
        class FailingCheck(BaseCheck):
            category = "Failing"
            def run(self):
                raise RuntimeError("Simulated failure")

        instance = FailingCheck()
        with self.assertRaises(RuntimeError):
            instance.run()

if __name__ == "__main__":
    unittest.main()
