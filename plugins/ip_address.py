"""IP address detector (IPv4/IPv6)."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="ip_address",
    type="ip_address",
    description="IPv4 and IPv6 addresses",
    priority=25,
)
class IPAddressPlugin(DetectorPlugin):
    _patterns = [
        re.compile(
            r'(?<![\.\d])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}'
            r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\.\d])'
        ),
    ]
