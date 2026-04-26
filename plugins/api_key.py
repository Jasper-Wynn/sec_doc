"""API key detector for various providers."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="api_key",
    type="api_key",
    description="API keys: GitHub, AWS, Stripe, Slack, SendGrid, generic",
    priority=30,
)
class APIKeyPlugin(DetectorPlugin):
    _patterns = [
        (re.compile(r'ghp_[a-zA-Z0-9]{36}'), 1.0),
        (re.compile(r'gho_[a-zA-Z0-9]{36}'), 1.0),
        (re.compile(r'(?:pk|sk|tk)_(?:live|test|proj)_[a-zA-Z0-9]{24,}'), 1.0),
        (re.compile(r'(?:sk|pk|tk)-(?:proj|live|test)-[a-zA-Z0-9]{20,}'), 1.0),
        (re.compile(r'xox[pbar]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32}'), 1.0),
        (re.compile(r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}'), 1.0),
        (re.compile(r'AKIA[A-Z0-9]{16}'), 0.95),
        (re.compile(r'(?i)(?:api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})'), 0.7),
        (re.compile(r'(?i)secret\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})'), 0.6),
    ]

    def detect(self, text: str, offset: int = 0) -> list:
        from scanner.models import SensitiveMatch
        matches = []
        for entry in self._patterns:
            pat, conf = entry if isinstance(entry, tuple) else (entry, 1.0)
            for m in pat.finditer(text):
                v = m.group(1) if m.lastindex and m.group(1) else m.group()
                s = (m.start(1) if m.lastindex else m.start()) + offset
                e = (m.end(1) if m.lastindex else m.end()) + offset
                matches.append(SensitiveMatch(
                    type=self.meta.type, value=v, start=s, end=e, confidence=conf))
        return matches
