#!/usr/bin/env python3

import sys
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from io import StringIO
from typing import Any, Dict, Generator, Optional


class TestMode(Enum):
    """Test modes available in the platform."""

    BASIC = "basic"  # Simple HTTP request (default)
    SQLI = "sqli"  # SQL Injection testing
    XSS = "xss"  # Cross-Site Scripting
    RATE_LIMIT = "rate_limit"  # Rate limiting tests
    AUTH = "auth"  # Authentication tests
    FUZZING = "fuzzing"  # General fuzzing


@dataclass
class HttpRequest:
    """
    Standardized HTTP request model.

    `body` is always a flat dict-like structure used for either:
    - JSON payloads (sent via the HTTP client's `json=` argument), or
    - form payloads (sent via the HTTP client's `data=` argument).
    """

    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Dict[str, Any] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    timeout: float = 30.0
    verbose: bool = False

    # Metadata for test modules
    test_mode: TestMode = TestMode.BASIC

    def __post_init__(self):
        """Normalize method to uppercase."""
        self.method = self.method.upper()


@dataclass
class HttpResponse:
    """
    Standardized HTTP response model.
    """

    status_code: int
    headers: Dict[str, str]
    body: str
    duration_ms: float
    cookies: Dict[str, str] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.now)

    @property
    def is_success(self) -> bool:
        """Check if response is successful (2xx status)."""
        return 200 <= self.status_code < 300

    @property
    def is_error(self) -> bool:
        """Check if response is error (4xx or 5xx status)."""
        return self.status_code >= 400


@dataclass
class TestResult:
    """
    Result from any test execution.
    """

    test_mode: TestMode
    test_name: str
    passed: bool
    message: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.now)

    def __str__(self) -> str:
        status = "✓ PASS" if self.passed else "✗ FAIL"
        return f"[{self.test_mode.value}] {status}: {self.test_name} - {self.message}"


@contextmanager
def capture_output(output_path: Optional[str]) -> Generator[None, None, None]:
    """Context manager that tees stdout to *output_path* when provided."""
    if not output_path:
        yield
        return

    buf = StringIO()
    original = sys.stdout

    class _Tee:
        def write(self, data: str) -> int:
            original.write(data)
            buf.write(data)
            return len(data)

        def flush(self) -> None:
            original.flush()

    sys.stdout = _Tee()  # type: ignore[assignment]
    try:
        yield
    finally:
        sys.stdout = original
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(buf.getvalue())
        except OSError as e:
            print(f"[warn] Could not write report to '{output_path}': {e}")
