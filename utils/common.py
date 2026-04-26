"""Shared helpers for handlers and other modules."""

from pathlib import Path
from typing import Any, List, Tuple

from scanner.models import RedactionStrategy, SensitiveMatch


def build_output_path(file_path, output_dir) -> Path:
    path = Path(file_path)
    return Path(output_dir) / f"{path.stem}_redacted{path.suffix}"


def coerce_strategy(strategy) -> RedactionStrategy:
    return RedactionStrategy(strategy) if isinstance(strategy, str) else strategy


def match_to_dict(match: SensitiveMatch) -> dict:
    return {
        'type': match.type,
        'value': match.value,
        'start': match.start,
        'end': match.end,
        'confidence': match.confidence,
        'context': match.context or '',
    }


def is_scannable_scalar(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    return isinstance(value, (str, int, float))


def build_structured_snippets(key_name: str, value: str) -> List[str]:
    return [
        f'{key_name}: {value}',
        f'{key_name}={value}',
        f'"{key_name}": "{value}"',
        f"'{key_name}': '{value}'",
    ]


def scan_structured_value(scanner_engine, key_name: str, value: str) -> Tuple[List[SensitiveMatch], bool]:
    plugin_hits = []
    seen = set()

    for snippet in build_structured_snippets(key_name, value):
        for plugin in scanner_engine.enabled_plugins:
            for match in plugin.detect(snippet):
                key = (match.type, match.start, match.end, match.value)
                if key not in seen:
                    plugin_hits.append(match)
                    seen.add(key)

    if plugin_hits:
        return plugin_hits, True

    return scanner_engine.scan_text(value), False


def best_structured_match_type(matches: List[SensitiveMatch]) -> str:
    # Keep type selection local to this decision point so callers don't
    # need to know about ranking details.
    type_priority = {
        'password': 1,
        'api_key': 2,
        'jwt': 3,
        'id_card': 4,
        'phone': 5,
        'sensitive_key': 10,
        'url': 20,
    }
    best = min(
        matches,
        key=lambda match: (type_priority.get(match.type, 50), -match.confidence),
    )
    return best.type
