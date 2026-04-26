"""File type detection and handler dispatcher."""

from pathlib import Path
from typing import Optional, Tuple

FILE_TYPE_MAP = {
    '.docx': ('office', 'DocxHandler'),
    '.xlsx': ('office', 'XlsxHandler'),
    '.pptx': ('office', 'PptxHandler'),
    '.py': ('code', 'CodeHandler'),
    '.js': ('code', 'CodeHandler'), '.jsx': ('code', 'CodeHandler'),
    '.ts': ('code', 'CodeHandler'), '.tsx': ('code', 'CodeHandler'),
    '.java': ('code', 'CodeHandler'),
    '.go': ('code', 'CodeHandler'),
    '.rs': ('code', 'CodeHandler'),
    '.c': ('code', 'CodeHandler'), '.cpp': ('code', 'CodeHandler'),
    '.cc': ('code', 'CodeHandler'), '.cxx': ('code', 'CodeHandler'),
    '.h': ('code', 'CodeHandler'), '.hpp': ('code', 'CodeHandler'),
    '.sh': ('code', 'CodeHandler'), '.bash': ('code', 'CodeHandler'),
    '.json': ('config', 'JsonHandler'),
    '.yaml': ('config', 'YamlHandler'), '.yml': ('config', 'YamlHandler'),
    '.toml': ('config', 'TomlHandler'),
    '.ini': ('config', 'IniHandler'), '.cfg': ('config', 'IniHandler'),
    '.env': ('config', 'EnvHandler'),
    '.txt': ('plain', 'PlainTextHandler'),
    '.md': ('plain', 'PlainTextHandler'),
    '.log': ('plain', 'PlainTextHandler'),
    '.csv': ('plain', 'PlainTextHandler'),
}

_handler_cache = {}


def _get_handler_class(category: str, class_name: str):
    cache_key = f"{category}.{class_name}"
    if cache_key in _handler_cache:
        return _handler_cache[cache_key]

    try:
        if category == 'office':
            from handlers.office_handler import DocxHandler, XlsxHandler, PptxHandler
            hmap = {'DocxHandler': DocxHandler, 'XlsxHandler': XlsxHandler, 'PptxHandler': PptxHandler}
        elif category == 'code':
            from handlers.code_handler import CodeHandler
            hmap = {'CodeHandler': CodeHandler}
        elif category == 'config':
            from handlers.config_handler import JsonHandler, YamlHandler, TomlHandler, IniHandler, EnvHandler
            hmap = {
                'JsonHandler': JsonHandler, 'YamlHandler': YamlHandler,
                'TomlHandler': TomlHandler, 'IniHandler': IniHandler,
                'EnvHandler': EnvHandler,
            }
        elif category == 'plain':
            from handlers.plaintext_handler import PlainTextHandler
            hmap = {'PlainTextHandler': PlainTextHandler}
        else:
            return None

        cls = hmap.get(class_name)
        if cls:
            _handler_cache[cache_key] = cls
            return cls
    except ImportError:
        return None
    return None


def get_handler(file_path):
    """Get handler instance for a file."""
    suffix = Path(file_path).suffix.lower()
    if suffix not in FILE_TYPE_MAP:
        return None
    category, class_name = FILE_TYPE_MAP[suffix]
    cls = _get_handler_class(category, class_name)
    if cls is None:
        return None
    try:
        return cls()
    except Exception:
        return None


def process_file(file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
    """Process a file: scan and redact, return (redacted_path, report_dict)."""
    handler = get_handler(file_path)
    if handler is None:
        return None, {'file': str(file_path), 'matches': [], 'error': 'No handler'}
    try:
        return handler.process(file_path, scanner_engine, strategy, output_dir)
    except Exception as e:
        error = f"{type(e).__name__}: {e}"
        return None, {'file': str(file_path), 'matches': [], 'error': error}


def get_supported_extensions():
    return sorted(set(FILE_TYPE_MAP.keys()))


def is_supported(file_path):
    return Path(file_path).suffix.lower() in FILE_TYPE_MAP
