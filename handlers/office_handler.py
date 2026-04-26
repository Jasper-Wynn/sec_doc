"""Office file handlers (DOCX, XLSX, PPTX) with style-preserving redaction."""

from pathlib import Path
from typing import List, Optional, Tuple
import hashlib

from scanner.models import SensitiveMatch, RedactionStrategy


def _mask_value(value: str, strategy: RedactionStrategy, match_type: str = "other") -> str:
    if strategy == RedactionStrategy.FULL:
        return '*' * len(value)
    elif strategy == RedactionStrategy.MASK:
        if len(value) <= 4:
            return '*' * len(value)
        s = min(3, len(value) // 3)
        e = min(4, len(value) // 3)
        return value[:s] + '*' * (len(value) - s - e) + value[-e:]
    elif strategy == RedactionStrategy.PARTIAL:
        if len(value) <= 4:
            return '*' * len(value)
        return value[:2] + '*' * (len(value) - 4) + value[-2:]
    elif strategy == RedactionStrategy.HASH:
        h = hashlib.sha256(value.encode()).hexdigest()[:16]
        return f"[{h}]"
    else:
        return f"[{match_type}_REDACTED]"


def _redact_text_simple(text: str, matches: List[SensitiveMatch], strategy: RedactionStrategy) -> str:
    if not matches or not text:
        return text
    result = text
    for m in sorted(matches, key=lambda x: x.start, reverse=True):
        repl = _mask_value(text[m.start:m.end], strategy, m.type)
        result = result[:m.start] + repl + result[m.end:]
    return result


class DocxHandler:
    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()
        self._doc = None

    def load(self) -> bool:
        from docx import Document
        try:
            self._doc = Document(str(self.file_path))
            return True
        except Exception as e:
            print(f"Error loading {self.file_path}: {e}")
            return False

    def _all_paragraphs(self):
        doc = self._doc
        for p in doc.paragraphs:
            yield p
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for p in cell.paragraphs:
                        yield p
        for section in doc.sections:
            for hdr in [section.header, section.first_page_header, section.even_page_header]:
                if hdr and not hdr.is_linked_to_previous:
                    for p in hdr.paragraphs:
                        yield p
            for ftr in [section.footer, section.first_page_footer, section.even_page_footer]:
                if ftr and not ftr.is_linked_to_previous:
                    for p in ftr.paragraphs:
                        yield p

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        if not self._doc and not self.load():
            return []
        all_matches = []
        offset = 0
        for para in self._all_paragraphs():
            text = para.text
            if text:
                matches = scanner_engine.scan_text(text, offset=offset)
                all_matches.extend(matches)
                offset += len(text)
        return all_matches

    def _redact_paragraph(self, para, matches, strategy, para_offset):
        runs_info = []
        pos = 0
        for run in para.runs:
            runs_info.append((run, pos, pos + len(run.text)))
            pos += len(run.text)

        full_text = ''.join(r.text for r in para.runs)
        para_len = len(full_text)
        if para_len == 0:
            return

        para_matches = [m for m in matches if para_offset <= m.start < para_offset + para_len]
        if not para_matches:
            return

        for match in para_matches:
            ls = match.start - para_offset
            le = match.end - para_offset
            replacement = _mask_value(full_text[ls:le], strategy, match.type)

            affected = []
            for i, (run, rs, re) in enumerate(runs_info):
                if not (le <= rs or ls >= re):
                    affected.append((i, run, rs, re))

            if not affected:
                continue

            idx, first_run, rs, re = affected[0]
            orig = first_run.text
            local_ls = ls - rs
            local_le = min(le - rs, len(orig))

            if len(affected) == 1:
                first_run.text = orig[:local_ls] + replacement + orig[local_le:]
            else:
                first_run.text = orig[:local_ls] + replacement
                for _, mid_run, _, _ in affected[1:-1]:
                    mid_run.text = ''
                _, last_run, lrs, _ = affected[-1]
                last_run.text = last_run.text[le - lrs:]

    def redact(self, scanner_engine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> int:
        if not self._doc and not self.load():
            return 0

        all_matches = []
        offset = 0
        for para in self._all_paragraphs():
            text = para.text
            if text:
                matches = scanner_engine.scan_text(text, offset=offset)
                all_matches.extend(matches)
                offset += len(text)

        if not all_matches:
            return 0

        offset = 0
        count = 0
        for para in self._all_paragraphs():
            text = para.text
            if text:
                self._redact_paragraph(para, all_matches, strategy, offset)
                count += len([m for m in all_matches if offset <= m.start < offset + len(text)])
                offset += len(text)

        return count

    def save(self, output_path: str) -> bool:
        try:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            self._doc.save(str(out))
            return True
        except Exception as e:
            print(f"Error saving {output_path}: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        self.file_path = Path(file_path)
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': 'Failed to load'}
        matches = self.scan(scanner_engine)
        strat = RedactionStrategy(strategy) if isinstance(strategy, str) else strategy
        self.redact(scanner_engine, strategy=strat)
        output_path = Path(output_dir) / f"{self.file_path.stem}_redacted{self.file_path.suffix}"
        self.save(str(output_path))
        return output_path, {
            'file': str(self.file_path),
            'matches': [_m2d(m) for m in matches],
            'redacted_file': str(output_path),
        }


class XlsxHandler:
    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()
        self._wb = None

    def load(self) -> bool:
        from openpyxl import load_workbook
        try:
            self._wb = load_workbook(str(self.file_path))
            return True
        except Exception as e:
            print(f"Error loading {self.file_path}: {e}")
            return False

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        if not self._wb and not self.load():
            return []
        all_matches = []
        for sheet in self._wb.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if cell.value and isinstance(cell.value, str):
                        matches = scanner_engine.scan_text(cell.value)
                        all_matches.extend(matches)
        return all_matches

    def redact(self, scanner_engine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> int:
        if not self._wb and not self.load():
            return 0
        count = 0
        for sheet in self._wb.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if cell.value and isinstance(cell.value, str):
                        matches = scanner_engine.scan_text(cell.value)
                        if matches:
                            cell.value = _redact_text_simple(cell.value, matches, strategy)
                            count += len(matches)
        return count

    def save(self, output_path: str) -> bool:
        try:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            self._wb.save(str(out))
            return True
        except Exception as e:
            print(f"Error saving {output_path}: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        self.file_path = Path(file_path)
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': 'Failed to load'}
        matches = self.scan(scanner_engine)
        strat = RedactionStrategy(strategy) if isinstance(strategy, str) else strategy
        self.redact(scanner_engine, strategy=strat)
        output_path = Path(output_dir) / f"{self.file_path.stem}_redacted{self.file_path.suffix}"
        self.save(str(output_path))
        return output_path, {
            'file': str(self.file_path),
            'matches': [_m2d(m) for m in matches],
            'redacted_file': str(output_path),
        }


class PptxHandler:
    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()
        self._prs = None

    def load(self) -> bool:
        from pptx import Presentation
        try:
            self._prs = Presentation(str(self.file_path))
            return True
        except Exception as e:
            print(f"Error loading {self.file_path}: {e}")
            return False

    def _all_paragraphs(self):
        for slide in self._prs.slides:
            for shape in slide.shapes:
                if shape.has_text_frame:
                    for para in shape.text_frame.paragraphs:
                        yield para

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        if not self._prs and not self.load():
            return []
        all_matches = []
        for para in self._all_paragraphs():
            text = para.text
            if text:
                matches = scanner_engine.scan_text(text)
                all_matches.extend(matches)
        return all_matches

    def redact(self, scanner_engine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> int:
        if not self._prs and not self.load():
            return 0
        count = 0
        for para in self._all_paragraphs():
            text = para.text
            if not text:
                continue
            matches = scanner_engine.scan_text(text)
            if not matches:
                continue

            full_text = text
            for match in sorted(matches, key=lambda x: x.start, reverse=True):
                replacement = _mask_value(full_text[match.start:match.end], strategy, match.type)

                runs = list(para.runs)
                pos = 0
                run_positions = []
                for run in runs:
                    run_positions.append((run, pos, pos + len(run.text)))
                    pos += len(run.text)

                ls = match.start
                le = match.end
                affected = [(i, r, rs, re) for i, (r, rs, re) in enumerate(run_positions)
                            if not (le <= rs or ls >= re)]

                if not affected:
                    continue

                idx, first_run, rs, re = affected[0]
                orig = first_run.text
                local_ls = ls - rs
                local_le = min(le - rs, len(orig))

                if len(affected) == 1:
                    first_run.text = orig[:local_ls] + replacement + orig[local_le:]
                else:
                    first_run.text = orig[:local_ls] + replacement
                    for _, mid_run, _, _ in affected[1:-1]:
                        mid_run.text = ''
                    _, last_run, lrs, _ = affected[-1]
                    last_run.text = last_run.text[le - lrs:]

                count += 1
        return count

    def save(self, output_path: str) -> bool:
        try:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            self._prs.save(str(out))
            return True
        except Exception as e:
            print(f"Error saving {output_path}: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        self.file_path = Path(file_path)
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': 'Failed to load'}
        matches = self.scan(scanner_engine)
        strat = RedactionStrategy(strategy) if isinstance(strategy, str) else strategy
        self.redact(scanner_engine, strategy=strat)
        output_path = Path(output_dir) / f"{self.file_path.stem}_redacted{self.file_path.suffix}"
        self.save(str(output_path))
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
