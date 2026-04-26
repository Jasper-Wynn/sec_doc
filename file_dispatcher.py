"""File type detection and handler dispatcher."""

from pathlib import Path
from typing import Optional, Tuple

from handlers.code_handler import CodeHandler
from handlers.config_handler import EnvHandler, IniHandler, JsonHandler, TomlHandler, YamlHandler
from handlers.office_handler import DocxHandler, PptxHandler, XlsxHandler
from handlers.plaintext_handler import PlainTextHandler


class HandlerRegistry:
    """Single place to register supported file extensions and their handlers."""

    def __init__(self) -> None:
        self._handlers = self._build_handlers()

    @staticmethod
    def _build_handlers() -> dict[str, type]:
        handlers: dict[str, type] = {}
        handlers.update(HandlerRegistry._map_extensions(DocxHandler, ".docx"))
        handlers.update(HandlerRegistry._map_extensions(XlsxHandler, ".xlsx"))
        handlers.update(HandlerRegistry._map_extensions(PptxHandler, ".pptx"))
        handlers.update(HandlerRegistry._map_extensions(
            CodeHandler,
            ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs",
            ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".sh", ".bash",
        ))
        handlers.update(HandlerRegistry._map_extensions(JsonHandler, ".json"))
        handlers.update(HandlerRegistry._map_extensions(YamlHandler, ".yaml", ".yml"))
        handlers.update(HandlerRegistry._map_extensions(TomlHandler, ".toml"))
        handlers.update(HandlerRegistry._map_extensions(IniHandler, ".ini", ".cfg"))
        handlers.update(HandlerRegistry._map_extensions(EnvHandler, ".env"))
        handlers.update(HandlerRegistry._map_extensions(PlainTextHandler, ".txt", ".md", ".log", ".csv"))
        return handlers

    @staticmethod
    def _map_extensions(handler_cls: type, *extensions: str) -> dict[str, type]:
        return {extension: handler_cls for extension in extensions}

    def create_handler(self, file_path) -> Optional[object]:
        handler_cls = self._handlers.get(Path(file_path).suffix.lower())
        if handler_cls is None:
            return None
        try:
            return handler_cls()
        except Exception:
            return None

    def supported_extensions(self) -> list[str]:
        return sorted(self._handlers.keys())

    def is_supported(self, file_path) -> bool:
        return Path(file_path).suffix.lower() in self._handlers


_registry: Optional[HandlerRegistry] = None


def _get_registry() -> HandlerRegistry:
    global _registry
    if _registry is None:
        _registry = HandlerRegistry()
    return _registry


def get_handler(file_path):
    """Get handler instance for a file."""
    return _get_registry().create_handler(file_path)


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
    return _get_registry().supported_extensions()


def is_supported(file_path):
    return _get_registry().is_supported(file_path)
