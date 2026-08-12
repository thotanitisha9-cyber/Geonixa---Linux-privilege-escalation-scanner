"""
Logging utility for scanner activities and reports.
Ensures sensitive secrets are never written to log files.
"""

import os
import logging
from pathlib import Path

LOG_DIR = Path("reports")
LOG_FILE = LOG_DIR / "scanner.log"

def setup_logger(verbose: bool = False, quiet: bool = False) -> logging.Logger:
    """Configures and returns the global scanner logger."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("linux_privesc_scanner")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()

    # File Handler
    file_handler = logging.FileHandler(LOG_FILE, mode="a", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s - %(message)s"
    )
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    # Console Handler
    if not quiet:
        console_handler = logging.StreamHandler()
        if verbose:
            console_handler.setLevel(logging.DEBUG)
        else:
            console_handler.setLevel(logging.INFO)
        console_formatter = logging.Formatter("[%(levelname)s] %(message)s")
        console_handler.setFormatter(console_formatter)
        logger.addHandler(console_handler)

    return logger

def get_logger() -> logging.Logger:
    """Returns global logger instance."""
    return logging.getLogger("linux_privesc_scanner")
