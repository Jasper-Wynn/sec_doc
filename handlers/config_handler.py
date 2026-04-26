"""Config file handlers for JSON, YAML, TOML, INI, ENV formats."""

import json
import re
import os
from typing import Any, List, Dict, Optional, Tuple
from abc import ABC, abstractmethod
from collections import OrderedDict

from handlers.common import (
    best_structured_match_type,
    build_output_path,
    coerce_strategy,
    is_scannable_scalar,
    match_to_dict,
    scan_structured_value,
)
from scanner.engine import ScannerEngine
from scanner.models import SensitiveMatch, RedactionStrategy


class BaseConfigHandler(ABC):
    def __init__(self):
        self.raw_content: str = ""
        self.parsed_data: Any = None
        self.file_path: str = ""
        self.matches: List[SensitiveMatch] = []

    @abstractmethod
    def load(self, file_path: str) -> bool: ...
    @abstractmethod
    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]: ...

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy) -> str:
        if not self.matches:
            return self.raw_content
        redacted, _ = scanner_engine.redact_text(self.raw_content, matches=self.matches, strategy=strategy)
        return redacted

    def save(self, output_path: str) -> bool:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(self.raw_content)
            return True
        except Exception as e:
            print(f"Error saving {output_path}: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[object], dict]:
        self.file_path = str(file_path)
        if not self.load(self.file_path):
            return None, {'file': self.file_path, 'matches': [], 'error': 'Failed to load'}
        matches = self.scan(scanner_engine)
        redacted = self.redact(scanner_engine, coerce_strategy(strategy))
        self.raw_content = redacted

        output_path = build_output_path(file_path, output_dir)
        self.save(str(output_path))
        return output_path, {
            'file': self.file_path,
            'matches': [match_to_dict(m) for m in matches],
            'redacted_file': str(output_path),
        }


def _scan_value(scanner_engine, value: str, raw_content: str, key_path: str, matches: list):
    """Scan a string value and add matches with positions in raw content."""
    seen = {(m.type, m.start, m.end) for m in matches}
    leaf_key = _leaf_key(key_path)
    structured_matches, plugin_mode = scan_structured_value(scanner_engine, leaf_key, value)

    if plugin_mode:
        pos = _find_value_position(raw_content, key_path, value)
        if pos >= 0:
            match_type = best_structured_match_type(structured_matches)
            span = (match_type, pos, pos + len(value))
            if span not in seen:
                matches.append(SensitiveMatch(
                    type=match_type,
                    value=value,
                    start=pos,
                    end=pos + len(value),
                    confidence=max((m.confidence for m in structured_matches), default=1.0),
                    metadata={"key": key_path, "structured_full_value": True},
                ))
                seen.add(span)
        return

    for m in structured_matches:
        pos = _find_value_position(raw_content, key_path, m.value)
        if pos >= 0 and (m.type, pos, pos + len(m.value)) not in seen:
            matches.append(SensitiveMatch(
                type=m.type, value=m.value,
                start=pos,
                end=pos + len(m.value),
                confidence=m.confidence,
                metadata={"key": key_path, **m.metadata},
            ))
            seen.add((m.type, pos, pos + len(m.value)))


def _leaf_key(key_path: str) -> str:
    return key_path.split('.')[-1].split('[')[0]


def _find_value_position(raw_content: str, key_path: str, value: str) -> int:
    leaf_key = _leaf_key(key_path)
    patterns = [
        f'"{leaf_key}"',
        f"'{leaf_key}'",
        leaf_key,
    ]
    for pattern in patterns:
        search_from = 0
        while True:
            key_pos = raw_content.find(pattern, search_from)
            if key_pos < 0:
                break
            value_pos = raw_content.find(value, key_pos)
            if value_pos >= 0:
                between = raw_content[key_pos:value_pos]
                if ':' in between or '=' in between:
                    return value_pos
            search_from = key_pos + len(pattern)
    return raw_content.find(value)


def _scan_nested_data(obj: Any, path: str, raw_content: str, scanner_engine: ScannerEngine,
                      matches: List[SensitiveMatch]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            child_path = f"{path}.{key}" if path else str(key)
            if is_scannable_scalar(value):
                _scan_value(scanner_engine, str(value), raw_content, child_path, matches)
            else:
                _scan_nested_data(value, child_path, raw_content, scanner_engine, matches)
        return

    if isinstance(obj, list):
        for index, item in enumerate(obj):
            child_path = f"{path}[{index}]"
            if is_scannable_scalar(item):
                _scan_value(scanner_engine, str(item), raw_content, child_path, matches)
            else:
                _scan_nested_data(item, child_path, raw_content, scanner_engine, matches)


class JsonHandler(BaseConfigHandler):
    def load(self, file_path: str) -> bool:
        self.file_path = file_path
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                self.raw_content = f.read()
            self.parsed_data = json.loads(self.raw_content, object_pairs_hook=OrderedDict)
            return True
        except Exception:
            return False

    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]:
        self.matches = []
        if self.parsed_data is None:
            return self.matches
        _scan_nested_data(self.parsed_data, "", self.raw_content, scanner_engine, self.matches)
        return self.matches


class YamlHandler(BaseConfigHandler):
    def load(self, file_path: str) -> bool:
        self.file_path = file_path
        try:
            import yaml
            with open(file_path, 'r', encoding='utf-8') as f:
                self.raw_content = f.read()
            self.parsed_data = yaml.safe_load(self.raw_content)
            return True
        except Exception:
            return False

    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]:
        self.matches = []
        if self.parsed_data is None:
            return self.matches
        _scan_nested_data(self.parsed_data, "", self.raw_content, scanner_engine, self.matches)
        return self.matches


class TomlHandler(BaseConfigHandler):
    def load(self, file_path: str) -> bool:
        self.file_path = file_path
        try:
            import toml
            with open(file_path, 'r', encoding='utf-8') as f:
                self.raw_content = f.read()
            self.parsed_data = toml.loads(self.raw_content)
            return True
        except Exception:
            return False

    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]:
        self.matches = []
        if self.parsed_data is None:
            return self.matches
        _scan_nested_data(self.parsed_data, "", self.raw_content, scanner_engine, self.matches)
        return self.matches


class IniHandler(BaseConfigHandler):
    def __init__(self):
        super().__init__()
        self.sections: Dict[str, Dict[str, str]] = {}

    def load(self, file_path: str) -> bool:
        self.file_path = file_path
        import configparser
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                self.raw_content = f.read()
            config = configparser.ConfigParser()
            config.read(file_path, encoding='utf-8')
            self.sections = {}
            for section in config.sections():
                self.sections[section] = dict(config.items(section))
            self.parsed_data = self.sections
            return True
        except Exception:
            return False

    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]:
        self.matches = []
        if not self.sections:
            return self.matches
        for section, options in self.sections.items():
            prefix = f"{section}." if section else ""
            for key, value in options.items():
                if isinstance(value, str):
                    _scan_value(scanner_engine, value, self.raw_content, f"{prefix}{key}", self.matches)
        return self.matches

class EnvHandler(BaseConfigHandler):
    def __init__(self):
        super().__init__()
        self.variables: Dict[str, str] = {}

    def load(self, file_path: str) -> bool:
        self.file_path = file_path
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                self.raw_content = f.read()
            self.variables = {}
            for line in self.raw_content.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith('#'):
                    continue
                m = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)=(.*)$', line)
                if m:
                    key, value = m.group(1), m.group(2)
                    if value and value[0] in '"\'"' and len(value) > 1 and value[-1] == value[0]:
                        value = value[1:-1]
                    self.variables[key] = value
            self.parsed_data = self.variables
            return True
        except Exception:
            return False

    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]:
        self.matches = []
        for key, value in self.variables.items():
            if isinstance(value, str):
                _scan_value(scanner_engine, value, self.raw_content, key, self.matches)
        return self.matches
