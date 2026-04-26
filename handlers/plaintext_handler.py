"""Plain text file handler for simple line-based scanning and redaction."""

from pathlib import Path
from typing import List, Tuple, Optional

from scanner.engine import ScannerEngine
from scanner.models import SensitiveMatch, RedactionStrategy


class PlainTextHandler:
    """Handler for plain text files using line-based scanning."""

    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()
        self._content: str = ""

    def load(self) -> bool:
        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='replace') as f:
                self._content = f.read()
            return True
        except Exception as e:
            print(f"Error reading {self.file_path}: {e}")
            return False

    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]:
        if not self._content and not self.load():
            return []
        return scanner_engine.scan_text(self._content)

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> str:
        if not self._content and not self.load():
            return ""
        redacted, _ = scanner_engine.redact_text(self._content, strategy=strategy)
        return redacted

    def save(self, output_path: str, content: Optional[str] = None) -> bool:
        try:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(out, 'w', encoding='utf-8') as f:
                f.write(content if content is not None else self._content)
            return True
        except Exception as e:
            print(f"Error saving {output_path}: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        """Unified interface for file_dispatcher.process_file."""
        self.file_path = Path(file_path)
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': 'Failed to load'}

        matches = self.scan(scanner_engine)
        redacted = self.redact(scanner_engine, strategy=RedactionStrategy(strategy) if isinstance(strategy, str) else strategy)

        output_path = Path(output_dir) / f"{self.file_path.stem}_redacted{self.file_path.suffix}"
        self.save(str(output_path), redacted)

        return output_path, {
            'file': str(self.file_path),
            'matches': [_match_to_dict(m) for m in matches],
            'redacted_file': str(output_path),
        }


def _match_to_dict(m: SensitiveMatch) -> dict:
    return {
        'type': m.type,
        'value': m.value,
        'start': m.start,
        'end': m.end,
        'confidence': m.confidence,
        'context': m.context or '',
    }
