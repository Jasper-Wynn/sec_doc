"""Phone number detector."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="phone",
    type="phone",
    description="Phone numbers: Chinese mobile, landline, 400, international",
    priority=10,
)
class PhonePlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'(?<!\d)(1[3-9]\d{9})(?!\d)'),
        re.compile(r'(?<!\d)(0[1-9]\d{1,2}[-\s]?\d{7,8})(?!\d)'),
        re.compile(r'(?<!\d)(400[-\s]?\d{3}[-\s]?\d{4})(?!\d)'),
        re.compile(r'(?<!\d)(\+\d{1,3}[-\s]?\(?\d{1,4}\)?[-\s]?\d{1,4}[-\s]?\d{1,9})(?!\d)'),
    ]
