"""Presidio-backed scanner engine with plugin-based custom recognizers.

This module handles the optional spaCy NLP model dependency gracefully:
- If a spaCy model is available, Presidio's full recognizers (including PERSON,
  LOCATION) are loaded.
- If not, the engine falls back to a no-op NLP engine and only loads
  regex-based recognizers (EMAIL, IP, PHONE, CREDIT_CARD, etc.) plus
  our custom plugins.
"""

import logging
import os
import tempfile
from typing import Iterator, Iterable, List, Dict, Optional, Tuple
from pathlib import Path

import spacy

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer import EntityRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpArtifacts, NlpEngine
from presidio_anonymizer import AnonymizerEngine

from scanner.models import SensitiveMatch, RedactionStrategy, RedactionDetail
from scanner.plugin_interface import PluginLoader, DetectorPlugin
from utils.redaction import apply_redaction

logger = logging.getLogger(__name__)


# ── No-op NLP engine for environments without a spaCy model ────────────

class NoOpNlpEngine(NlpEngine):
    """Minimal NLP engine that satisfies Presidio's interface without a model.

    Uses ``spacy.blank("en")`` (no download required) to produce the
    ``NlpArtifacts`` that Presidio's ``AnalyzerEngine.analyze`` expects.
    Only regex-based recognizers work with this engine.
    """

    engine_name = "no_op"
    is_available = True

    def __init__(self) -> None:
        self._nlp: Optional[Dict[str, spacy.language.Language]] = None

    def load(self) -> None:
        self._nlp = {"en": spacy.blank("en")}

    def is_loaded(self) -> bool:
        return self._nlp is not None

    def process_text(self, text: str, language: str) -> NlpArtifacts:
        doc = self._nlp[language](text)
        tokens_indices = [t.idx for t in doc]
        lemmas = [t.lemma_ for t in doc]
        return NlpArtifacts(
            entities=[],
            tokens=doc,
            tokens_indices=tokens_indices,
            lemmas=lemmas,
            nlp_engine=self,
            language=language,
        )

    def process_batch(
        self,
        texts: Iterable[str],
        language: str,
        batch_size: int = 1,
        n_process: int = 1,
        **kwargs,
    ) -> Iterator[Tuple[str, NlpArtifacts]]:
        for text in texts:
            yield text, self.process_text(text, language)

    def is_stopword(self, word: str, language: str) -> bool:
        return False

    def is_punct(self, word: str, language: str) -> bool:
        return False

    def get_supported_entities(self) -> List[str]:
        return []

    def get_supported_languages(self) -> List[str]:
        return ["en"]


# ── Engine factory with graceful degradation ───────────────────────────

def _try_load_spacy_model(model_name: str) -> Optional[spacy.language.Language]:
    """Return the loaded spaCy model, or None if not installed."""
    try:
        if spacy.util.is_package(model_name) or Path(model_name).exists():
            return spacy.load(model_name)
    except Exception:
        pass
    return None


def _create_analyzer_engine() -> Tuple[AnalyzerEngine, bool]:
    """Create an AnalyzerEngine, falling back if spaCy models are missing.

    Returns (analyzer_engine, has_nlp_model).
    *has_nlp_model* tells the caller whether PERSON / LOCATION etc. are available.
    """
    # Prefer the small model; many users won't have the large one.
    spacy_models = ["en_core_web_sm", "en_core_web_lg"]
    loaded_nlp: Optional[spacy.language.Language] = None
    loaded_name: Optional[str] = None

    for name in spacy_models:
        nlp = _try_load_spacy_model(name)
        if nlp is not None:
            loaded_nlp = nlp
            loaded_name = name
            break

    if loaded_nlp is not None:
        logger.info("Using spaCy model: %s", loaded_name)
        # Default path — let Presidio build its own registry + NLP engine.
        return AnalyzerEngine(), True

    logger.warning(
        "No spaCy English model found (tried %s). "
        "Falling back to regex-only recognizers. "
        "PERSON and LOCATION entities will not be detected. "
        "Install a model with: python -m spacy download en_core_web_sm",
        spacy_models,
    )

    # Fallback path — no-op NLP engine + registry without SpacyRecognizer.
    nlp_engine = NoOpNlpEngine()
    nlp_engine.load()

    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(languages=["en"])

    # SpacyRecognizer is the only one that needs a real spaCy model.
    registry.recognizers = [
        r for r in registry.recognizers if r.name != "SpacyRecognizer"
    ]

    return AnalyzerEngine(registry=registry, nlp_engine=nlp_engine), False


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
    # PERSON and LOCATION require a spaCy model; they are appended dynamically
    # in load_plugins() when a model is present.
    _BASE_BUILTIN_ENTITIES = [
        "EMAIL_ADDRESS", "IP_ADDRESS",
        "CREDIT_CARD", "US_SSN",
    ]

    def __init__(self, plugins_dir: Optional[str] = None):
        self._configure_tldextract()
        self._loader = PluginLoader(plugins_dir)
        self._plugins: Dict[str, DetectorPlugin] = {}
        self._analyzer: Optional[AnalyzerEngine] = None
        self._anonymizer = AnonymizerEngine()
        self._builtin_entities: List[str] = list(self._BASE_BUILTIN_ENTITIES)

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

        # Create AnalyzerEngine with graceful fallback for missing spaCy models.
        self._analyzer, has_nlp_model = _create_analyzer_engine()

        if has_nlp_model:
            self._builtin_entities = self._BASE_BUILTIN_ENTITIES + ["PERSON", "LOCATION"]
        else:
            self._builtin_entities = list(self._BASE_BUILTIN_ENTITIES)

        # Register each plugin as an EntityRecognizer
        for plugin in self._plugins.values():
            recognizer = PluginEntityRecognizer(plugin)
            self._analyzer.registry.add_recognizer(recognizer)

        return self

    # ── plugin management ─────────────────────────────────────────

    def get_plugin(self, name: str) -> Optional[DetectorPlugin]:
        return self._plugins.get(name)

    def enable_plugin(self, name: str) -> None:
        p = self._plugins.get(name)
        if p:
            p.enable()

    def disable_plugin(self, name: str) -> None:
        p = self._plugins.get(name)
        if p:
            p.disable()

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
        all_entities = list(set(enabled_types + self._builtin_entities))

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
        return apply_redaction(
            value=original,
            strategy=strategy,
            match_type=match_type,
            structured_full_value=bool(metadata and metadata.get("structured_full_value")),
        )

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
