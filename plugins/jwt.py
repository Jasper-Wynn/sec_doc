"""JWT token detector."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="jwt",
    type="jwt",
    description="JSON Web Tokens (eyJ...)",
    priority=40,
)
class JWTPlugin(DetectorPlugin):
    _patterns = [re.compile(r'(eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)')]

    def _validate(self, value: str) -> bool:
        parts = value.split('.')
        return len(parts) == 3 and all(len(p) >= 10 for p in parts)
