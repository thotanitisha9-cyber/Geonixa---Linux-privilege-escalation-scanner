"""
System command execution helpers.
Strictly prohibits shell=True for security.
"""

import subprocess
import shutil
from typing import Tuple, List

def command_exists(cmd: str) -> bool:
    """Checks if executable binary command exists on system PATH."""
    return shutil.which(cmd) is not None

def run_command(cmd: List[str], timeout: int = 10) -> Tuple[int, str, str]:
    """
    Safely runs command list without shell execution (shell=False).
    Returns (returncode, stdout, stderr).
    """
    if not isinstance(cmd, list) or not cmd:
        return -1, "", "Invalid command structure: Command must be a non-empty list."

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            shell=False,
            check=False
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return -1, "", f"Command binary not found: '{cmd[0]}'"
    except subprocess.TimeoutExpired:
        return -1, "", f"Command execution timed out ({timeout}s): {' '.join(cmd)}"
    except Exception as e:
        return -1, "", str(e)
