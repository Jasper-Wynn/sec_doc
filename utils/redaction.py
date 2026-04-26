"""Shared helpers for turning detected spans into redacted text."""

import hashlib

from scanner.models import RedactionStrategy


def apply_redaction(value: str, strategy: RedactionStrategy, match_type: str = "other",
                    structured_full_value: bool = False) -> str:
    if structured_full_value or strategy == RedactionStrategy.FULL:
        return '*' * len(value)
    if strategy == RedactionStrategy.MASK:
        if len(value) <= 4:
            return '*' * len(value)
        start = min(3, len(value) // 3)
        end = min(4, len(value) // 3)
        return value[:start] + '*' * (len(value) - start - end) + value[-end:]
    if strategy == RedactionStrategy.PARTIAL:
        if len(value) <= 4:
            return '*' * len(value)
        return value[:2] + '*' * (len(value) - 4) + value[-2:]
    if strategy == RedactionStrategy.HASH:
        digest = hashlib.sha256(value.encode()).hexdigest()[:16]
        return f"[{digest}]"
    return f"[{match_type}_REDACTED]"
