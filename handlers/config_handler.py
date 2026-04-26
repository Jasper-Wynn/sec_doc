"""Config file handlers for JSON, YAML, TOML, INI, ENV formats."""

import json
import re
import os
from typing import List, Dict, Any, Optional, Tuple
from abc import ABC, abstractmethod
from collections import OrderedDict

from scanner.engine import ScannerEngine
from scanner.models import SensitiveMatch, RedactionStrategy

SENSITIVE_KEY_PATTERNS = [
    'password', 'passwd', 'pwd', 'secret', 'token', 'api_key', 'apikey',
    'private_key', 'privatekey', 'credential', 'auth', 'access_key',
    'secret_key', 'session_key', 'encryption_key', 'database_url',
    'db_password', 'redis_url', 'mongo_url', 'connection_string',
    'jwt_secret', 'signing_key', 'api_secret', 'access_token',
    'refresh_token', 'auth_token', 'bearer_token', 'client_secret',
    'client_id', 'oauth_token', 'webhook_secret', 'endpoint_secret',
    'webhook_url', 's3_access_key', 's3_secret_key', 'aws_key',
    'aws_secret', 'ssh_key', 'passphrase', 'license_key',
]


def is_sensitive_key(key: str) -> bool:
    if not key:
        return False
    kl = key.lower().strip()
    return any(p in kl for p in SENSITIVE_KEY_PATTERNS)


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
    @abstractmethod
    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy) -> str: ...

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
        strat = RedactionStrategy(strategy) if isinstance(strategy, str) else strategy
        redacted = self.redact(scanner_engine, strat)
        self.raw_content = redacted

        p = __import__('pathlib').Path(file_path)
        output_path = __import__('pathlib').Path(output_dir) / f"{p.stem}_redacted{p.suffix}"
        self.save(str(output_path))
        return output_path, {
            'file': self.file_path,
            'matches': [_m2d(m) for m in matches],
            'redacted_file': str(output_path),
        }


def _scan_value(scanner_engine, value: str, raw_content: str, key_path: str, matches: list):
    """Scan a string value and add matches with positions in raw content."""
    if is_sensitive_key(key_path.split('.')[-1].split('[')[0]):
        pos = raw_content.find(value)
        if pos >= 0:
            matches.append(SensitiveMatch(
                type="other", value=value,
                start=pos, end=pos + len(value),
                confidence=0.9, metadata={"key": key_path, "reason": "sensitive_key"}
            ))
    else:
        found = scanner_engine.scan_text(value)
        for m in found:
            pos = raw_content.find(m.value)
            if pos >= 0:
                matches.append(SensitiveMatch(
                    type=m.type, value=m.value,
                    start=pos, end=pos + len(m.value),
                    confidence=m.confidence, metadata={"key": key_path}
                ))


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

        def scan_obj(obj, path=""):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    cp = f"{path}.{k}" if path else k
                    if isinstance(v, str):
                        _scan_value(scanner_engine, v, self.raw_content, cp, self.matches)
                    elif isinstance(v, (dict, list)):
                        scan_obj(v, cp)
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    scan_obj(item, f"{path}[{i}]")

        scan_obj(self.parsed_data)
        return self.matches

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy) -> str:
        if not self.matches:
            return self.raw_content
        redacted, _ = scanner_engine.redact_text(self.raw_content, matches=self.matches, strategy=strategy)
        return redacted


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

        def scan_obj(obj, path=""):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    cp = f"{path}.{k}" if path else str(k)
                    if isinstance(v, str):
                        _scan_value(scanner_engine, v, self.raw_content, cp, self.matches)
                    else:
                        scan_obj(v, cp)
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    scan_obj(item, f"{path}[{i}]")

        scan_obj(self.parsed_data)
        return self.matches

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy) -> str:
        if not self.matches:
            return self.raw_content
        redacted, _ = scanner_engine.redact_text(self.raw_content, matches=self.matches, strategy=strategy)
        return redacted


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

        def scan_obj(obj, path=""):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    cp = f"{path}.{k}" if path else str(k)
                    if isinstance(v, str):
                        _scan_value(scanner_engine, v, self.raw_content, cp, self.matches)
                    else:
                        scan_obj(v, cp)
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    scan_obj(item, f"{path}[{i}]")

        scan_obj(self.parsed_data)
        return self.matches

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy) -> str:
        if not self.matches:
            return self.raw_content
        redacted, _ = scanner_engine.redact_text(self.raw_content, matches=self.matches, strategy=strategy)
        return redacted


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

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy) -> str:
        if not self.matches:
            return self.raw_content
        redacted, _ = scanner_engine.redact_text(self.raw_content, matches=self.matches, strategy=strategy)
        return redacted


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

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy) -> str:
        if not self.matches:
            return self.raw_content
        redacted, _ = scanner_engine.redact_text(self.raw_content, matches=self.matches, strategy=strategy)
        return redacted


def _m2d(m: SensitiveMatch) -> dict:
    return {
        'type': m.type, 'value': m.value,
        'start': m.start, 'end': m.end,
        'confidence': m.confidence, 'context': m.context or '',
    }
