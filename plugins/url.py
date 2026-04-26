"""Sensitive URL detector."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="url",
    type="url",
    description="URLs containing sensitive paths or query parameters",
    priority=45,
)
class URLPlugin(DetectorPlugin):
    _patterns = [re.compile(r'(?:https?|mysql|postgres|postgresql|redis|mongodb|amqp|ftp|jdbc)://[^\s<>"\'\(\)\[\]{}]+', re.IGNORECASE)]
    _sensitive_keywords = ['token', 'key', 'password', 'secret', 'auth', 'api', 'session', 'credential']

    def _validate(self, value: str) -> bool:
        if any(kw in value.lower() for kw in self._sensitive_keywords):
            return True
        # Detect URLs with embedded credentials (user:pass@host)
        if re.search(r'://[^/\s:]+:[^/\s@]+@', value):
            return True
        return False
