"""Email address detector."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="email",
    type="email",
    description="Email addresses",
    priority=15,
)
class EmailPlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'(?<!\w)[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?!\w)'),
    ]

    def _validate(self, value: str) -> bool:
        parts = value.rsplit('@', 1)
        if len(parts) != 2 or not parts[0]:
            return False
        tld = parts[1].rsplit('.', 1)[-1]
        return len(tld) >= 2 and tld.isalpha()
