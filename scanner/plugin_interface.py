"""Plugin infrastructure: base class, @rule decorator, and dynamic loader."""

import importlib
import inspect
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from scanner.models import SensitiveMatch


@dataclass
class PluginMeta:
    name: str
    type: str           # match type string, e.g. "phone", "email"
    description: str
    version: str = "1.0"
    priority: int = 50  # lower = higher priority in dedup
    enabled: bool = True


# ── @rule decorator: sets meta on the plugin class ──────────────────────

def rule(**kwargs):
    """Class decorator to configure a DetectorPlugin in one place.

    Usage:
        @rule(name="phone", type="phone", description="Phone numbers", priority=10)
        class PhonePlugin(DetectorPlugin):
            _patterns = [re.compile(r'1[3-9]\d{9}')]
    """
    def decorator(cls):
        cls._rule_meta = kwargs
        return cls
    return decorator


# ── Base class with built-in detect loop ────────────────────────────────

class DetectorPlugin:
    """Base class. Subclasses just define _patterns and optionally _validate.

    _patterns can be:
      - list[re.Pattern]  → each match is a finding at confidence 1.0
      - list[tuple[re.Pattern, float]]  → (pattern, confidence)
      - list[tuple[re.Pattern, bool]]   → (pattern, use_capture_group_1)

    For tuples with bool=True, the value comes from group(1).
    For anything needing custom logic, override detect() directly.
    """

    meta: PluginMeta
    _patterns: list = []
    _rule_meta: dict = {}  # set by @rule decorator

    def __init__(self):
        meta_kwargs = getattr(self.__class__, '_rule_meta', {})
        self.meta = PluginMeta(
            name=meta_kwargs.get('name', 'unknown'),
            type=meta_kwargs.get('type', 'unknown'),
            description=meta_kwargs.get('description', ''),
            version=meta_kwargs.get('version', '1.0'),
            priority=meta_kwargs.get('priority', 50),
        )

    def detect(self, text: str, offset: int = 0) -> List[SensitiveMatch]:
        """Default detect: iterate _patterns, optional _validate, build matches."""
        matches = []
        for entry in self._patterns:
            pat, confidence, use_group = self._normalize_pattern_entry(entry)

            for m in pat.finditer(text):
                value, start, end = self._extract_match_value(m, offset, use_group)

                if hasattr(self, '_validate') and not self._validate(value):
                    continue

                if self._is_excluded(value):
                    continue

                matches.append(SensitiveMatch(
                    type=self.meta.type, value=value,
                    start=start, end=end, confidence=confidence))

        return matches

    @staticmethod
    def _normalize_pattern_entry(entry):
        if not isinstance(entry, tuple):
            return entry, 1.0, False

        pattern, extra = entry
        if isinstance(extra, float):
            return pattern, extra, False
        if isinstance(extra, bool):
            return pattern, 1.0, extra
        return pattern, 1.0, False

    @staticmethod
    def _extract_match_value(match, offset: int, use_group: bool):
        if use_group and match.lastindex and match.group(1):
            return match.group(1), match.start(1) + offset, match.end(1) + offset
        return match.group(), match.start() + offset, match.end() + offset

    def _is_excluded(self, value: str) -> bool:
        exclude = getattr(self, '_exclude', None)
        return bool(exclude and value.lower().strip('\'"') in exclude)

    def enable(self):  self.meta.enabled = True
    def disable(self): self.meta.enabled = False

    @property
    def is_enabled(self) -> bool:
        return self.meta.enabled


# ── Plugin loader ───────────────────────────────────────────────────────

class PluginLoader:
    """Discover and load DetectorPlugin subclasses from a directory."""

    def __init__(self, plugins_dir: Optional[str] = None):
        if plugins_dir is None:
            plugins_dir = str(Path(__file__).parent.parent / "plugins")
        self.plugins_dir = Path(plugins_dir)
        self._plugins: Dict[str, DetectorPlugin] = {}

    def discover(self) -> List[str]:
        if not self.plugins_dir.exists():
            return []
        return sorted(
            f.stem for f in self.plugins_dir.glob("*.py")
            if f.stem != "__init__" and not f.stem.startswith("_")
        )

    def load_plugin(self, module_name: str) -> Optional[DetectorPlugin]:
        try:
            self._ensure_plugins_dir_on_path()
            mod = importlib.import_module(module_name)
            plugin_class = self._find_plugin_class(mod)
            if plugin_class is None:
                return None

            instance = plugin_class()
            if not instance.meta.name or instance.meta.name == 'unknown':
                return None

            self._plugins[instance.meta.name] = instance
            return instance
        except Exception as e:
            print(f"[plugin] Failed to load {module_name}: {e}")
            return None

    def load_all(self) -> Dict[str, DetectorPlugin]:
        for name in self.discover():
            self.load_plugin(name)
        return self._plugins

    def get_plugin(self, name: str) -> Optional[DetectorPlugin]:
        return self._plugins.get(name)

    def enable_only(self, names: List[str]):
        for name, plugin in self._plugins.items():
            if name in names:
                plugin.enable()
            else:
                plugin.disable()

    def get_enabled(self) -> List[DetectorPlugin]:
        return [p for p in self._plugins.values() if p.is_enabled]

    def list_plugins(self) -> List[Dict]:
        return [
            {"name": p.meta.name, "type": p.meta.type,
             "description": p.meta.description, "priority": p.meta.priority,
             "version": p.meta.version, "enabled": p.is_enabled}
            for p in self._plugins.values()
        ]

    def _ensure_plugins_dir_on_path(self) -> None:
        plugins_dir = str(self.plugins_dir)
        if plugins_dir not in sys.path:
            sys.path.insert(0, plugins_dir)

    @staticmethod
    def _find_plugin_class(module) -> Optional[type]:
        for attr_name in dir(module):
            obj = getattr(module, attr_name)
            if inspect.isclass(obj) and issubclass(obj, DetectorPlugin) and obj is not DetectorPlugin:
                return obj
        return None
