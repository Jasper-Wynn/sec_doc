"""Code file handler using tree-sitter for AST-based sensitive data detection."""

from pathlib import Path
from typing import Optional, List, Tuple
import importlib

import tree_sitter
from tree_sitter import Language, Parser

from scanner.engine import ScannerEngine
from scanner.models import SensitiveMatch, RedactionStrategy


LANGUAGE_MODULES = {
    'python': 'tree_sitter_python',
    'javascript': 'tree_sitter_javascript',
    'java': 'tree_sitter_java',
    'go': 'tree_sitter_go',
    'rust': 'tree_sitter_rust',
    'c': 'tree_sitter_c',
    'cpp': 'tree_sitter_cpp',
    'bash': 'tree_sitter_bash',
}


class CodeHandler:
    """Handler for code files using tree-sitter AST parsing."""

    SUPPORTED_EXTENSIONS = {
        '.py': 'python', '.js': 'javascript', '.jsx': 'javascript',
        '.java': 'java', '.go': 'go', '.rs': 'rust',
        '.c': 'c', '.cpp': 'cpp', '.cc': 'cpp', '.cxx': 'cpp',
        '.h': 'c', '.hpp': 'cpp', '.hxx': 'cpp',
        '.sh': 'bash', '.bash': 'bash', '.zsh': 'bash',
    }

    STRING_NODE_TYPES = {
        'string', 'string_literal', 'interpreted_string_literal',
        'raw_string_literal', 'char_literal', 'template_string',
    }
    COMMENT_NODE_TYPES = {'comment', 'line_comment', 'block_comment'}

    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()
        self.language_name = self._detect_language()
        self._source: str = ""

    def _detect_language(self) -> Optional[str]:
        return self.SUPPORTED_EXTENSIONS.get(self.file_path.suffix.lower())

    def _get_language(self) -> Optional[Language]:
        module_name = LANGUAGE_MODULES.get(self.language_name)
        if not module_name:
            return None
        try:
            mod = importlib.import_module(module_name)
            return Language(mod.language())
        except (ImportError, AttributeError):
            return None

    def load(self) -> bool:
        try:
            with open(self.file_path, 'r', encoding='utf-8', errors='replace') as f:
                self._source = f.read()
            return True
        except Exception as e:
            print(f"Error reading {self.file_path}: {e}")
            return False

    def _parse(self):
        if not self._source:
            return None
        lang = self._get_language()
        if not lang:
            return None
        try:
            parser = Parser(lang)
            tree = parser.parse(bytes(self._source, 'utf8'))
            return tree.root_node
        except Exception:
            return None

    def _find_strings_and_comments(self, root) -> List[tuple]:
        """Walk AST to find string literal and comment nodes."""
        results = []

        def walk(node):
            if node.type in self.STRING_NODE_TYPES:
                results.append((node, 'string'))
            elif node.type in self.COMMENT_NODE_TYPES:
                results.append((node, 'comment'))
            for child in node.children:
                walk(child)

        walk(root)
        return results

    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]:
        if not self._source and not self.load():
            return []

        root = self._parse()
        if root is None:
            return scanner_engine.scan_text(self._source)

        # Phase 1: AST scan — entities within string/comment nodes
        matches = []
        for node, kind in self._find_strings_and_comments(root):
            text = self._source[node.start_byte:node.end_byte]
            node_matches = scanner_engine.scan_text(text, offset=node.start_byte)
            matches.extend(node_matches)

        # Phase 2: Full-line scan via direct plugin calls — for context-dependent
        # patterns (password=..., DB_PASSWORD = "...") that need the full line
        existing = {(m.start, m.end, m.type) for m in matches}
        offset = 0
        for line in self._source.splitlines():
            line_start = self._source.find(line, offset)
            if line_start < 0:
                offset += len(line) + 1
                continue
            for plugin in scanner_engine.enabled_plugins:
                for m in plugin.detect(line, offset=line_start):
                    if (m.start, m.end, m.type) not in existing:
                        matches.append(m)
                        existing.add((m.start, m.end, m.type))
            offset = line_start + len(line) + 1

        # Dedup same-span different-type: prefer specific type over sensitive_key
        type_priority = {'password': 1, 'api_key': 2, 'jwt': 3, 'sensitive_key': 99}
        span_map = {}  # (start, end) -> best match
        for m in matches:
            span = (m.start, m.end)
            if span not in span_map:
                span_map[span] = m
            elif type_priority.get(m.type, 50) < type_priority.get(span_map[span].type, 50):
                span_map[span] = m

        return sorted(span_map.values(), key=lambda m: m.start)

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy = RedactionStrategy.MASK,
               matches: List[SensitiveMatch] = None) -> str:
        if not self._source and not self.load():
            return ""

        if matches is None:
            matches = self.scan(scanner_engine)

        if not matches:
            return self._source

        # Apply all match replacements from end to start
        result = self._source
        for m in sorted(matches, key=lambda m: m.start, reverse=True):
            original = result[m.start:m.end]
            repl = self._apply_strategy(original, m.value, strategy, m.type)
            result = result[:m.start] + repl + result[m.end:]

        return result

    @staticmethod
    def _apply_strategy(original: str, value: str, strategy: RedactionStrategy,
                        match_type: str) -> str:
        import hashlib
        if strategy == RedactionStrategy.FULL:
            return '*' * len(original)
        elif strategy == RedactionStrategy.MASK:
            if len(original) <= 4:
                return '*' * len(original)
            s = min(3, len(original) // 3)
            e = min(4, len(original) // 3)
            return original[:s] + '*' * (len(original) - s - e) + original[-e:]
        elif strategy == RedactionStrategy.PARTIAL:
            if len(original) <= 4:
                return '*' * len(original)
            return original[:2] + '*' * (len(original) - 4) + original[-2:]
        elif strategy == RedactionStrategy.HASH:
            return hashlib.sha256(value.encode()).hexdigest()[:16]
        elif strategy == RedactionStrategy.REPLACE:
            return f"[{match_type}_REDACTED]"
        return '*' * len(original)

    def save(self, output_path: str, content: Optional[str] = None) -> bool:
        try:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(out, 'w', encoding='utf-8') as f:
                f.write(content if content is not None else self._source)
            return True
        except Exception as e:
            print(f"Error saving {output_path}: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        """Unified interface for file_dispatcher.process_file."""
        self.file_path = Path(file_path)
        self.language_name = self._detect_language()
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': 'Failed to load'}

        matches = self.scan(scanner_engine)
        strat = RedactionStrategy(strategy) if isinstance(strategy, str) else strategy
        redacted = self.redact(scanner_engine, strategy=strat, matches=matches)

        output_path = Path(output_dir) / f"{self.file_path.stem}_redacted{self.file_path.suffix}"
        self.save(str(output_path), redacted)

        return output_path, {
            'file': str(self.file_path),
            'matches': [_m2d(m) for m in matches],
            'redacted_file': str(output_path),
        }


def _m2d(m: SensitiveMatch) -> dict:
    return {
        'type': m.type, 'value': m.value,
        'start': m.start, 'end': m.end,
        'confidence': m.confidence, 'context': m.context or '',
    }
