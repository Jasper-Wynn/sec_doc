"""Chinese ID card detector (18-digit with checksum)."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="id_card",
    type="id_card",
    description="Chinese 18-digit ID card with checksum validation",
    priority=5,
)
class IDCardPlugin(DetectorPlugin):
    _patterns = [re.compile(r'(?<!\d)(\d{17}[\dXx])(?!\d)')]

    _WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    _CHECK = '10X98765432'

    def _validate(self, value: str) -> bool:
        s = value.upper()
        if len(s) != 18 or not s[:17].isdigit() or s[17] not in '0123456789X':
            return False
        try:
            y, m, d = int(s[6:10]), int(s[10:12]), int(s[12:14])
            if not (1900 <= y <= 2100 and 1 <= m <= 12 and 1 <= d <= 31):
                return False
        except ValueError:
            return False
        total = sum(int(s[i]) * self._WEIGHTS[i] for i in range(17))
        return self._CHECK[total % 11] == s[17]
