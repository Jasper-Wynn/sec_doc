"""Presidio-backed scanner engine with plugin-based custom recognizers."""

import hashlib
from typing import List, Dict, Optional
from pathlib import Path

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry, Pattern, PatternRecognizer
from presidio_analyzer.recognizer_registry import RecognizerRegistry
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from scanner.models import SensitiveMatch, RedactionStrategy, RedactionDetail
from scanner.plugin_interface import PluginLoader, DetectorPlugin


# ── Bridge: our plugin → Presidio custom recognizer ──────────────────

class PluginRecognizerBridge(PatternRecognizer):
    """Wraps our DetectorPlugin into a Presidio-compatible Recognizer."""

    def __init__(self, plugin: DetectorPlugin):
        # Build Presidio patterns from plugin._patterns
        presidio_patterns = []
        for i, entry in enumerate(plugin._patterns):
            if isinstance(entry, tuple):
                pat_obj, extra = entry
                if isinstance(extra, float):
                    strength = extra
                else:
                    strength = 1.0
            else:
                pat_obj = entry
                strength = 1.0

            presidio_patterns.append(Pattern(
                name=f"{plugin.meta.name}_pattern_{i}",
                regex=pat_obj.pattern,
                score=strength,
            ))

        super().__init__(
            supported_entity=plugin.meta.type,
            name=plugin.meta.name,
            patterns=presidio_patterns,
            supported_language="en",
        )
        self._plugin = plugin

    def validate_result(self, pattern_text):
        """Hook our plugin's _validate into Presidio's pipeline."""
        if hasattr(self._plugin, '_validate'):
            return self._plugin._validate(pattern_text)
        return True

    def invalidate_result(self, pattern_text):
        if hasattr(self._plugin, '_validate'):
            return not self._plugin._validate(pattern_text)
        return False


# ── Main engine ────────────────────────────────────────────────────────

class PresidioScannerEngine:
    """Presidio analyzer + our plugins as custom recognizers + our file handlers."""

    def __init__(self, plugins_dir: Optional[str] = None):
        self._loader = PluginLoader(plugins_dir)
        self._plugins: Dict[str, DetectorPlugin] = {}
        self._analyzer: Optional[AnalyzerEngine] = None
        self._anonymizer = AnonymizerEngine()

    def load_plugins(self) -> 'PresidioScannerEngine':
        """Load our plugins AND register them as Presidio recognizers."""
        self._plugins = self._loader.load_all()

        # Build Presidio registry with built-in + our custom recognizers
        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(languages=["en"])

        # Register each of our plugins as a Presidio recognizer
        for plugin in self._plugins.values():
            recognizer = PluginRecognizerBridge(plugin)
            registry.add_recognizer(recognizer)

        self._analyzer = AnalyzerEngine(registry=registry)
        return self

    # ── plugin management (same interface as before) ─────────────

    def get_plugin(self, name: str) -> Optional[DetectorPlugin]:
        return self._plugins.get(name)

    def enable_plugin(self, name: str) -> None:
        p = self._plugins.get(name)
        if p: p.enable()

    def disable_plugin(self, name: str) -> None:
        p = self._plugins.get(name)
        if p: p.disable()

    def enable_only(self, names: List[str]) -> None:
        self._loader.enable_only(names)

    def list_plugins(self) -> List[Dict]:
        return self._loader.list_plugins()

    @property
    def enabled_plugins(self) -> List[DetectorPlugin]:
        return self._loader.get_enabled()

    # ── scan via Presidio ────────────────────────────────────────

    def scan_text(self, text: str, offset: int = 0) -> List[SensitiveMatch]:
        if not text:
            return []

        # Determine which entity types to scan for
        enabled_types = [p.meta.type for p in self.enabled_plugins]
        # Always include Presidio built-in types
        all_entities = list(set(enabled_types + [
            "PHONE_NUMBER", "EMAIL_ADDRESS", "IP_ADDRESS",
            "PERSON", "LOCATION", "CREDIT_CARD", "US_SSN",
            "URL", "DATE_TIME",
        ]))

        results = self._analyzer.analyze(
            text=text,
            language="en",
            entities=all_entities,
        )

        matches = []
        for r in results:
            # Filter by minimum confidence
            if r.score < 0.3:
                continue

            # Map Presidio entity types to our naming
            match_type = self._map_type(r.entity_type)
            matches.append(SensitiveMatch(
                type=match_type,
                value=text[r.start:r.end],
                start=r.start + offset,
                end=r.end + offset,
                confidence=r.score,
            ))

        return self._deduplicate(matches)

    @staticmethod
    def _map_type(entity_type: str) -> str:
        mapping = {
            "PHONE_NUMBER": "phone",
            "EMAIL_ADDRESS": "email",
            "IP_ADDRESS": "ip_address",
            "PERSON": "person",
            "LOCATION": "location",
            "CREDIT_CARD": "credit_card",
            "US_SSN": "ssn",
            "URL": "url",
            "DATE_TIME": "date_time",
        }
        return mapping.get(entity_type, entity_type.lower())

    def scan_text_with_context(self, text: str, ctx: int = 20) -> List[SensitiveMatch]:
        matches = self.scan_text(text)
        for m in matches:
            m.context = text[max(0, m.start - ctx):min(len(text), m.end + ctx)]
        return matches

    # ── redact ───────────────────────────────────────────────────

    def redact_text(self, text: str, matches: Optional[List[SensitiveMatch]] = None,
                    strategy: RedactionStrategy = RedactionStrategy.MASK, **kw) -> tuple:
        if matches is None:
            matches = self.scan_text(text)
        if not matches:
            return text, []

        sorted_m = sorted(matches, key=lambda m: m.start, reverse=True)
        redacted = text
        details = []
        for m in sorted_m:
            original = redacted[m.start:m.end] if m.start < len(redacted) else m.value
            repl = self._apply(original, m.value, strategy, m.type)
            redacted = redacted[:m.start] + repl + redacted[m.end:]
            details.append(RedactionDetail(
                original_value=m.value, redacted_value=repl,
                type=m.type, position=m.start, strategy=strategy))
        return redacted, details

    def _apply(self, original: str, value: str, strategy: RedactionStrategy,
               match_type: str) -> str:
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

    # ── dedup ────────────────────────────────────────────────────

    def _deduplicate(self, matches: List[SensitiveMatch]) -> List[SensitiveMatch]:
        if not matches:
            return []
        matches.sort(key=lambda m: (m.start, -m.confidence))
        result = []
        for m in matches:
            dup = False
            for i, ex in enumerate(result):
                if m.overlaps_with(ex):
                    if m.confidence > ex.confidence:
                        result[i] = m
                    dup = True
                    break
            if not dup:
                result.append(m)
        result.sort(key=lambda m: m.start)
        return result


def create_default_engine(plugins_dir: Optional[str] = None) -> PresidioScannerEngine:
    return PresidioScannerEngine(plugins_dir).load_plugins()
