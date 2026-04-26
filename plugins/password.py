"""Password pattern detector."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="password",
    type="password",
    description="Password patterns in text and config files",
    priority=35,
)
class PasswordPlugin(DetectorPlugin):
    _patterns = [
        (re.compile(r'(?i)(?:password|passwd|pwd|pass)\s*(?:=|:)\s*["\']?([^\s\'"<>;]{4,30})'), True),
        (re.compile(r'(?i)["\']password["\']\s*:\s*["\']([^"\']{4,30})["\']'), True),
    ]
    _exclude = {'true', 'false', 'null', 'yes', 'no', 'your_password', 'changeme', 'example'}
