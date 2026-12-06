"""Central logging configuration for LinkGuard."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from app.config import Settings, get_settings

_CONFIGURED = False
LOGGER_NAME = "linkguard"


def configure_logging(settings: Settings | None = None) -> logging.Logger:
    """Configure the LinkGuard logger once per process."""

    global _CONFIGURED

    settings = settings or get_settings()
    logger = logging.getLogger(LOGGER_NAME)

    if _CONFIGURED:
        return logger

    level = getattr(logging, settings.log_level, logging.INFO)
    logger.setLevel(level)
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console = logging.StreamHandler()
    console.setFormatter(formatter)
    logger.addHandler(console)

    try:
        settings.log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            settings.log_file,
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        logger.warning("Could not open log file; continuing with console logging only.")

    _CONFIGURED = True
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a child logger under the LinkGuard namespace."""

    if name:
        return logging.getLogger(f"{LOGGER_NAME}.{name}")
    return logging.getLogger(LOGGER_NAME)
