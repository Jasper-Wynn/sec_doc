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

        # AST scan: string literals and comments
        matches = []
        ast_spans = set()
        for node, kind in self._find_strings_and_comments(root):
            text = self._source[node.start_byte:node.end_byte]
            node_matches = scanner_engine.scan_text(text, offset=node.start_byte)
            matches.extend(node_matches)
            ast_spans.add((node.start_byte, node.end_byte))

        # Full line scan: catch key=value patterns (e.g. DB_PASSWORD = "...")
        # that AST-only scan misses since it loses variable name context
        for line_no, line in enumerate(self._source.splitlines()):
            line_start = self._source.find(line)
            if line_start < 0:
                continue
            line_matches = scanner_engine.scan_text(line, offset=line_start)
            for m in line_matches:
                # Only add matches not already covered by AST scan
                if not any(s <= m.start and m.end <= e for s, e in ast_spans):
                    matches.append(m)

        return matches

    def redact(self, scanner_engine: ScannerEngine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> str:
        if not self._source and not self.load():
            return ""

        root = self._parse()
        if root is None:
            redacted, _ = scanner_engine.redact_text(self._source, strategy=strategy)
            return redacted

        # Collect all replacements as (start_byte, end_byte, replacement)
        replacements = []
        for node, kind in self._find_strings_and_comments(root):
            text = self._source[node.start_byte:node.end_byte]
            node_matches = scanner_engine.scan_text(text)
            if not node_matches:
                continue

            # Redact within this node
            redacted_text, _ = scanner_engine.redact_text(text, matches=node_matches, strategy=strategy)
            replacements.append((node.start_byte, node.end_byte, redacted_text))

        # Apply replacements from end to start to preserve offsets
        result = self._source
        for start, end, repl in sorted(replacements, key=lambda x: x[0], reverse=True):
            result = result[:start] + repl + result[end:]

        return result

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
        redacted = self.redact(scanner_engine, strategy=strat)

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
