"""Data models - shared across scanner, no plugin-specific types here."""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from datetime import datetime
from enum import Enum


class RedactionStrategy(Enum):
    MASK = "mask"
    FULL = "full"
    PARTIAL = "partial"
    HASH = "hash"
    REPLACE = "replace"


@dataclass
class SensitiveMatch:
    """A single detected sensitive item. type is a free-form string set by each plugin."""
    type: str          # e.g. "phone", "email", "id_card" - defined in plugin, not enum
    value: str
    start: int
    end: int
    confidence: float = 1.0
    context: Optional[str] = None
    metadata: Dict = field(default_factory=dict)

    def __post_init__(self):
        if self.start < 0:
            raise ValueError("start cannot be negative")
        if self.end <= self.start:
            raise ValueError("end must be > start")

    @property
    def length(self) -> int:
        return self.end - self.start

    def overlaps_with(self, other: 'SensitiveMatch') -> bool:
        return not (self.end <= other.start or self.start >= other.end)

    def __str__(self) -> str:
        return f"{self.type}:{self.value[:20]}"


@dataclass
class ScanStats:
    total_matches: int = 0
    by_type: Dict[str, int] = field(default_factory=dict)
    scan_duration_ms: float = 0.0
    files_scanned: int = 0
    files_with_matches: int = 0

    def add_match(self, match_type: str) -> None:
        self.total_matches += 1
        self.by_type[match_type] = self.by_type.get(match_type, 0) + 1


@dataclass
class ScanResult:
    source: str
    matches: List[SensitiveMatch] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    scanned_at: datetime = field(default_factory=datetime.now)
    error: Optional[str] = None


@dataclass
class RedactionDetail:
    original_value: str
    redacted_value: str
    type: str
    position: int
    strategy: RedactionStrategy


@dataclass
class RedactionReport:
    input_source: str
    output_source: str
    total_redacted: int
    details: List[RedactionDetail] = field(default_factory=list)
    strategy: RedactionStrategy = RedactionStrategy.MASK
    created_at: datetime = field(default_factory=datetime.now)
    stats: ScanStats = field(default_factory=ScanStats)
