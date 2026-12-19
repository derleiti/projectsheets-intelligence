"""Shared error + secret-guard helpers (no dependencies, avoids cycles)."""
from __future__ import annotations

import re
from typing import Any

SECRET_KEY = re.compile(r"(token|password|passwd|secret|api[_-]?key|credential|private[_-]?key|authorization|cookie)", re.I)


class IntelligenceError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def assert_no_secrets(obj: Any, path: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if SECRET_KEY.search(str(k)):
                raise IntelligenceError("secret_field", f"secret-looking field rejected: {path}{k}")
            assert_no_secrets(v, f"{path}{k}.")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            assert_no_secrets(v, f"{path}{i}.")


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("[redacted]" if SECRET_KEY.search(str(k)) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj
