"""Office file handlers (DOCX, XLSX, PPTX) with style-preserving redaction."""

from pathlib import Path
from typing import Iterable, List, Optional, Tuple
import hashlib

from handlers.common import build_output_path, coerce_strategy, match_to_dict
from scanner.models import SensitiveMatch, RedactionStrategy


def _mask_value(value: str, strategy: RedactionStrategy, match_type: str = "other") -> str:
    if strategy == RedactionStrategy.FULL:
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


def _redact_text_simple(text: str, matches: List[SensitiveMatch], strategy: RedactionStrategy) -> str:
    if not text or not matches:
        return text

    result = text
    for match in sorted(matches, key=lambda item: item.start, reverse=True):
        replacement = _mask_value(text[match.start:match.end], strategy, match.type)
        result = result[:match.start] + replacement + result[match.end:]
    return result


def _save_document(document, output_path: str) -> bool:
    try:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        document.save(str(out))
        return True
    except Exception as exc:
        print(f"Error saving {output_path}: {exc}")
        return False


def _build_report(file_path: Path, output_path: Path, matches: List[SensitiveMatch]) -> dict:
    return {
        'file': str(file_path),
        'matches': [match_to_dict(match) for match in matches],
        'redacted_file': str(output_path),
    }


def _replace_text_in_runs(runs: List, start: int, end: int, replacement: str) -> bool:
    run_positions = []
    position = 0
    for run in runs:
        text = run.text or ""
        run_positions.append((run, position, position + len(text)))
        position += len(text)

    affected = [(run, run_start, run_end) for run, run_start, run_end in run_positions
                if not (end <= run_start or start >= run_end)]
    if not affected:
        return False

    first_run, first_start, _ = affected[0]
    original = first_run.text or ""
    local_start = start - first_start
    local_end = min(end - first_start, len(original))

    if len(affected) == 1:
        first_run.text = original[:local_start] + replacement + original[local_end:]
        return True

    first_run.text = original[:local_start] + replacement
    for middle_run, _, _ in affected[1:-1]:
        middle_run.text = ''

    last_run, last_start, _ = affected[-1]
    last_run.text = (last_run.text or "")[end - last_start:]
    return True


class _OfficeHandlerBase:
    document = None

    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()

    def save(self, output_path: str) -> bool:
        return _save_document(self.document, output_path)

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        self.file_path = Path(file_path)
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': 'Failed to load'}

        matches = self.scan(scanner_engine)
        self.redact(scanner_engine, strategy=coerce_strategy(strategy))
        output_path = build_output_path(self.file_path, output_dir)
        self.save(str(output_path))
        return output_path, _build_report(self.file_path, output_path, matches)


class DocxHandler(_OfficeHandlerBase):
    def __init__(self, file_path: str = ""):
        super().__init__(file_path)
        self.document = None

    def load(self) -> bool:
        from docx import Document

        try:
            self.document = Document(str(self.file_path))
            return True
        except Exception as exc:
            print(f"Error loading {self.file_path}: {exc}")
            return False

    def _all_paragraphs(self) -> Iterable:
        for paragraph in self.document.paragraphs:
            yield paragraph
        for table in self.document.tables:
            for row in table.rows:
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        yield paragraph
        for section in self.document.sections:
            for header in [section.header, section.first_page_header, section.even_page_header]:
                if header and not header.is_linked_to_previous:
                    for paragraph in header.paragraphs:
                        yield paragraph
            for footer in [section.footer, section.first_page_footer, section.even_page_footer]:
                if footer and not footer.is_linked_to_previous:
                    for paragraph in footer.paragraphs:
                        yield paragraph

    def _paragraph_texts(self) -> Iterable[Tuple[object, str, int]]:
        offset = 0
        for paragraph in self._all_paragraphs():
            text = paragraph.text
            if text:
                yield paragraph, text, offset
                offset += len(text)

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        if not self.document and not self.load():
            return []

        matches = []
        for _, text, offset in self._paragraph_texts():
            matches.extend(scanner_engine.scan_text(text, offset=offset))
        return matches

    def redact(self, scanner_engine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> int:
        if not self.document and not self.load():
            return 0

        matches = self.scan(scanner_engine)
        if not matches:
            return 0

        count = 0
        for paragraph, text, offset in self._paragraph_texts():
            paragraph_matches = [match for match in matches if offset <= match.start < offset + len(text)]
            for match in paragraph_matches:
                local_start = match.start - offset
                local_end = match.end - offset
                replacement = _mask_value(text[local_start:local_end], strategy, match.type)
                if _replace_text_in_runs(list(paragraph.runs), local_start, local_end, replacement):
                    count += 1
        return count


class XlsxHandler(_OfficeHandlerBase):
    def __init__(self, file_path: str = ""):
        super().__init__(file_path)
        self.document = None

    def load(self) -> bool:
        from openpyxl import load_workbook

        try:
            self.document = load_workbook(str(self.file_path))
            return True
        except Exception as exc:
            print(f"Error loading {self.file_path}: {exc}")
            return False

    def _string_cells(self) -> Iterable[Tuple[object, str]]:
        for sheet in self.document.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str) and cell.value:
                        yield cell, cell.value

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        if not self.document and not self.load():
            return []

        matches = []
        for _, value in self._string_cells():
            matches.extend(scanner_engine.scan_text(value))
        return matches

    def redact(self, scanner_engine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> int:
        if not self.document and not self.load():
            return 0

        count = 0
        for cell, value in self._string_cells():
            matches = scanner_engine.scan_text(value)
            if not matches:
                continue
            cell.value = _redact_text_simple(value, matches, strategy)
            count += len(matches)
        return count


class PptxHandler(_OfficeHandlerBase):
    def __init__(self, file_path: str = ""):
        super().__init__(file_path)
        self.document = None

    def load(self) -> bool:
        from pptx import Presentation

        try:
            self.document = Presentation(str(self.file_path))
            return True
        except Exception as exc:
            print(f"Error loading {self.file_path}: {exc}")
            return False

    def _all_paragraphs(self) -> Iterable:
        for slide in self.document.slides:
            for shape in slide.shapes:
                if shape.has_text_frame:
                    for paragraph in shape.text_frame.paragraphs:
                        yield paragraph

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        if not self.document and not self.load():
            return []

        matches = []
        for paragraph in self._all_paragraphs():
            if paragraph.text:
                matches.extend(scanner_engine.scan_text(paragraph.text))
        return matches

    def redact(self, scanner_engine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> int:
        if not self.document and not self.load():
            return 0

        count = 0
        for paragraph in self._all_paragraphs():
            text = paragraph.text
            if not text:
                continue

            matches = scanner_engine.scan_text(text)
            for match in sorted(matches, key=lambda item: item.start, reverse=True):
                replacement = _mask_value(text[match.start:match.end], strategy, match.type)
                if _replace_text_in_runs(list(paragraph.runs), match.start, match.end, replacement):
                    count += 1
        return count
