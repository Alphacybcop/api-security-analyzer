#!/usr/bin/env python3
from __future__ import annotations

from typing import Optional

# Keep tests focused on test logic; avoid duplicating HTTP plumbing here.
# Import the module (not the symbol) to avoid occasional linter/IDE false-positives
# where re-exported or newly-added symbols aren’t picked up immediately.
from src.core import http_client
from src.core.models import HttpRequest, HttpResponse


def basic_test(
    request: HttpRequest, *, cookie_jar_path: Optional[str] = None
) -> HttpResponse:

    response = http_client.send(request, cookie_jar_path=cookie_jar_path)

    if request.verbose:
        print(
            f"[DEBUG] basic_test: received status={response.status_code}, "
            f"duration_ms={response.duration_ms:.2f}"
        )

    return response
