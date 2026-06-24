"""
app/core/logging.py
===================
Centralized, structured logging configuration using structlog.

Every log entry is emitted as JSON for easy ingestion by log aggregators
(Splunk, Elasticsearch, CloudWatch, etc.).  A stdlib `logging` bridge
ensures that third-party libraries (uvicorn, httpx, etc.) also emit
structured JSON.

Usage:
    from app.core.logging import get_logger

    logger = get_logger(__name__)
    logger.info("event.description", key="value", count=42)
"""

from __future__ import annotations

import logging
import logging.config
import sys
from typing import Any

import structlog
from structlog.types import EventDict, Processor

from app.config import settings


def _add_app_context(
    logger: Any,  # noqa: ANN401
    method_name: str,
    event_dict: EventDict,
) -> EventDict:
    """Inject application-level metadata into every log entry."""
    event_dict["app"] = settings.app_name
    event_dict["env"] = settings.app_env
    return event_dict


def _drop_color_message_key(
    logger: Any,  # noqa: ANN401
    method_name: str,
    event_dict: EventDict,
) -> EventDict:
    """
    Uvicorn adds a 'color_message' key that duplicates 'message'.
    Remove it to keep JSON output clean.
    """
    event_dict.pop("color_message", None)
    return event_dict


def configure_logging() -> None:
    """
    Configure structlog and the stdlib logging bridge.

    Call this exactly once at application startup (in main.py).
    """
    log_level = settings.app_log_level.upper()
    numeric_level = getattr(logging, log_level, logging.INFO)

    # -------------------------------------------------------------------------
    # Shared pre-chain processors (run before the final renderer)
    # -------------------------------------------------------------------------
    shared_processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.StackInfoRenderer(),
        _drop_color_message_key,
        _add_app_context,
    ]

    # -------------------------------------------------------------------------
    # Structlog configuration
    # -------------------------------------------------------------------------
    structlog.configure(
        processors=shared_processors
        + [
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # -------------------------------------------------------------------------
    # stdlib logging bridge — formats stdlib log records as JSON via structlog
    # -------------------------------------------------------------------------
    formatter = structlog.stdlib.ProcessorFormatter(
        # These processors run *only* on stdlib records (not structlog ones)
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.ExceptionRenderer(),
            structlog.processors.JSONRenderer(),
        ],
    )

    # Build handler list
    handlers: list[logging.Handler] = []

    # Console / stdout handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    handlers.append(console_handler)

    # Optional file handler for audit log
    if settings.audit_log_file:
        file_handler = logging.FileHandler(settings.audit_log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)

    root_logger = logging.getLogger()
    root_logger.handlers = handlers
    root_logger.setLevel(numeric_level)

    # Quiet noisy third-party loggers
    for noisy_logger in ("uvicorn.access", "httpx", "httpcore"):
        logging.getLogger(noisy_logger).setLevel(logging.WARNING)


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """
    Return a bound structlog logger for the given module name.

    Args:
        name: Typically ``__name__`` of the calling module.

    Returns:
        A structlog BoundLogger instance.
    """
    return structlog.get_logger(name)
