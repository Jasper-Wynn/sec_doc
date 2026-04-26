"""Presidio-backed scanner engine with plugin-based custom recognizers."""

import hashlib
import os
import tempfile
from typing import List, Dict, Optional
from pathlib import Path

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer import EntityRecognizer, RecognizerResult
from presidio_anonymizer import AnonymizerEngine

from scanner.models import SensitiveMatch, RedactionStrategy, RedactionDetail
from scanner.plugin_interface import PluginLoader, DetectorPlugin


# ── Bridge: our plugin → Presidio EntityRecognizer ────────────────────

class PluginEntityRecognizer(EntityRecognizer):
    """Wraps a DetectorPlugin as a Presidio EntityRecognizer.

    Unlike PatternRecognizer, this calls plugin.detect() directly,
    preserving capture groups and custom detect() overrides.
    """

    def __init__(self, plugin: DetectorPlugin):
        self._plugin = plugin
        super().__init__(
            supported_entities=[plugin.meta.type],
            name=plugin.meta.name,
            supported_language="en",
        )

    def load(self) -> None:
        pass

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts,
    ) -> List[RecognizerResult]:
        if self._plugin.meta.type not in entities:
            return []

        matches = self._plugin.detect(text, offset=0)

        results = []
        for m in matches:
            results.append(RecognizerResult(
                entity_type=m.type,
                start=m.start,
                end=m.end,
                score=m.confidence,
                recognition_metadata={
                    RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                    RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                },
            ))
        return results


# ── Main engine ────────────────────────────────────────────────────────

class PresidioScannerEngine:
    """Presidio analyzer + our plugins as custom recognizers + our file handlers."""

    # Presidio built-in entity types we enable (URL excluded — too noisy)
    BUILTIN_ENTITIES = [
        "EMAIL_ADDRESS", "IP_ADDRESS",
        "PERSON", "LOCATION", "CREDIT_CARD", "US_SSN",
    ]

    def __init__(self, plugins_dir: Optional[str] = None):
        self._configure_tldextract()
        self._loader = PluginLoader(plugins_dir)
        self._plugins: Dict[str, DetectorPlugin] = {}
        self._analyzer: Optional[AnalyzerEngine] = None
        self._anonymizer = AnonymizerEngine()

    @staticmethod
    def _configure_tldextract() -> None:
        cache_dir = Path(tempfile.gettempdir()) / "sec_doc_tldextract"
        os.environ.setdefault("TLDEXTRACT_CACHE", str(cache_dir))
        try:
            import tldextract
            tldextract.extract = tldextract.TLDExtract(
                suffix_list_urls=(),
                cache_dir=os.environ["TLDEXTRACT_CACHE"],
            )
        except Exception:
            pass

    def load_plugins(self) -> 'PresidioScannerEngine':
        """Load our plugins AND register them as Presidio recognizers."""
        self._plugins = self._loader.load_all()

        # Build Presidio registry with built-in + our custom recognizers
        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(languages=["en"])

        # Register each plugin as an EntityRecognizer
        for plugin in self._plugins.values():
            recognizer = PluginEntityRecognizer(plugin)
            registry.add_recognizer(recognizer)

        self._analyzer = AnalyzerEngine(registry=registry)
        return self

    # ── plugin management ─────────────────────────────────────────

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

        # Build entity list: enabled plugin types + Presidio built-in types
        enabled_types = [p.meta.type for p in self.enabled_plugins]
        all_entities = list(set(enabled_types + self.BUILTIN_ENTITIES))

        results = self._analyzer.analyze(
            text=text,
            language="en",
            entities=all_entities,
        )

        matches = []
        for r in results:
            if r.score < 0.3:
                continue

            match_type = self._map_type(r.entity_type)

            metadata = {
                "source": "custom_plugin" if r.entity_type in enabled_types else "presidio_builtin",
            }

            matches.append(SensitiveMatch(
                type=match_type,
                value=text[r.start:r.end],
                start=r.start + offset,
                end=r.end + offset,
                confidence=r.score,
                metadata=metadata,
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
            repl = self._apply(original, m.value, strategy, m.type, m.metadata)
            redacted = redacted[:m.start] + repl + redacted[m.end:]
            details.append(RedactionDetail(
                original_value=m.value, redacted_value=repl,
                type=m.type, position=m.start, strategy=strategy))
        return redacted, details

    def _apply(self, original: str, value: str, strategy: RedactionStrategy,
               match_type: str, metadata: Optional[Dict] = None) -> str:
        if metadata and metadata.get("structured_full_value"):
            return '*' * len(original)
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

    # ── dedup exact duplicate spans only ──────────────────────────

    def _deduplicate(self, matches: List[SensitiveMatch]) -> List[SensitiveMatch]:
        if not matches:
            return []
        matches.sort(key=lambda m: (m.start, m.end, m.type))
        result = []
        seen_spans = set()
        for m in matches:
            span = (m.start, m.end)
            if span in seen_spans:
                continue
            seen_spans.add(span)
            result.append(m)
        return result


def create_default_engine(plugins_dir: Optional[str] = None) -> PresidioScannerEngine:
    return PresidioScannerEngine(plugins_dir).load_plugins()
