"""
AXIOM Security Arena — Async Retry Utilities.

Provides configurable retry decorators with exponential backoff
for resilient API calls.
"""

from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass, field
from functools import wraps
from typing import Any, Callable, Sequence, Type

from app.core.logging_config import get_logger

logger = get_logger(__name__)


@dataclass
class RetryConfig:
    """Configuration for retry behaviour."""

    max_retries: int = 3
    backoff_factor: float = 2.0
    max_delay: float = 60.0
    jitter: bool = True
    retryable_status_codes: list[int] = field(
        default_factory=lambda: [429, 500, 502, 503, 504]
    )
    retryable_exceptions: tuple[Type[Exception], ...] = (
        ConnectionError,
        TimeoutError,
        OSError,
    )


def async_retry(
    max_retries: int = 3,
    backoff_factor: float = 2.0,
    max_delay: float = 60.0,
    retryable_exceptions: tuple[Type[Exception], ...] = (Exception,),
) -> Callable:
    """
    Async retry decorator with exponential backoff and jitter.

    Parameters
    ----------
    max_retries : int
        Maximum number of retry attempts.
    backoff_factor : float
        Multiplier for exponential backoff.
    max_delay : float
        Maximum delay between retries in seconds.
    retryable_exceptions : tuple
        Exception types that trigger a retry.
    """

    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            last_exception: Exception | None = None

            for attempt in range(max_retries + 1):
                try:
                    return await func(*args, **kwargs)
                except retryable_exceptions as exc:
                    last_exception = exc

                    if attempt == max_retries:
                        logger.error(
                            "retry_exhausted",
                            function=func.__name__,
                            attempt=attempt + 1,
                            max_retries=max_retries,
                            error_type=type(exc).__name__,
                        )
                        raise

                    delay = min(
                        backoff_factor ** attempt, max_delay
                    )
                    # Add jitter: ±25%
                    jitter = delay * 0.25 * (2 * random.random() - 1)
                    delay = max(0.1, delay + jitter)

                    logger.warning(
                        "retry_attempt",
                        function=func.__name__,
                        attempt=attempt + 1,
                        max_retries=max_retries,
                        delay_seconds=round(delay, 2),
                        error_type=type(exc).__name__,
                    )

                    await asyncio.sleep(delay)

            # Should not reach here, but just in case
            if last_exception:
                raise last_exception

        return wrapper

    return decorator
