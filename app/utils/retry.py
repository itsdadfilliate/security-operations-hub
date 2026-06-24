"""
app/utils/retry.py
==================
Retry decorators and helpers built on ``tenacity``.

Centralizing retry logic means:
  - All integration clients use consistent retry behaviour.
  - Retry parameters are tunable via config without touching integration code.
  - Retry attempts are always logged with structured context.

Usage:
    from app.utils.retry import with_retry

    @with_retry(max_attempts=3)
    async def call_external_api() -> dict:
        ...
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any, TypeVar

from tenacity import (
    AsyncRetrying,
    RetryError,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from app.config import settings
from app.core.exceptions import (
    IntegrationRateLimitError,
    IntegrationTimeoutError,
)
from app.core.logging import get_logger

logger = get_logger(__name__)

F = TypeVar("F", bound=Callable[..., Any])

# Exception types that should trigger a retry
_RETRYABLE_EXCEPTIONS = (
    IntegrationTimeoutError,
    IntegrationRateLimitError,
    asyncio.TimeoutError,
    ConnectionError,
    OSError,
)


def with_retry(
    *,
    max_attempts: int | None = None,
    min_wait: float = 0.5,
    max_wait: float = 10.0,
    reraise: bool = True,
) -> Callable[[F], F]:
    """
    Decorator factory: wrap an async function with exponential-backoff retry.

    Args:
        max_attempts: Maximum retry count. Defaults to ``HTTP_MAX_RETRIES``.
        min_wait: Minimum backoff in seconds.
        max_wait: Maximum backoff in seconds.
        reraise: If True, re-raise the last exception after exhausting retries.
                 If False, ``RetryError`` is raised instead.

    Returns:
        A decorator that applies retry logic to an async function.
    """
    effective_max = max_attempts if max_attempts is not None else settings.http_max_retries

    def decorator(func: F) -> F:
        import functools

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:  # noqa: ANN401
            attempt = 0
            async for attempt_ctx in AsyncRetrying(
                stop=stop_after_attempt(effective_max),
                wait=wait_exponential(
                    multiplier=settings.http_retry_backoff_factor,
                    min=min_wait,
                    max=max_wait,
                ),
                retry=retry_if_exception_type(_RETRYABLE_EXCEPTIONS),
                reraise=reraise,
            ):
                with attempt_ctx:
                    attempt += 1
                    if attempt > 1:
                        logger.warning(
                            "retry.attempt",
                            function=func.__qualname__,
                            attempt=attempt,
                            max_attempts=effective_max,
                        )
                    return await func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator


async def retry_call(
    coro_fn: Callable[..., Any],
    *args: Any,
    max_attempts: int | None = None,
    **kwargs: Any,
) -> Any:  # noqa: ANN401
    """
    Call an async function with retry logic without using a decorator.

    Useful when retry parameters need to be dynamic.

    Args:
        coro_fn: The async callable to invoke.
        *args: Positional arguments for the callable.
        max_attempts: Override retry count.
        **kwargs: Keyword arguments for the callable.

    Returns:
        Return value of ``coro_fn``.
    """
    effective_max = max_attempts if max_attempts is not None else settings.http_max_retries
    async for attempt in AsyncRetrying(
        stop=stop_after_attempt(effective_max),
        wait=wait_exponential(
            multiplier=settings.http_retry_backoff_factor,
            min=0.5,
            max=10.0,
        ),
        retry=retry_if_exception_type(_RETRYABLE_EXCEPTIONS),
        reraise=True,
    ):
        with attempt:
            return await coro_fn(*args, **kwargs)
