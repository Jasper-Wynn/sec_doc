"""Chinese ID card detector (18-digit with checksum)."""
import re
from scanner.plugin_interface import DetectorPlugin, rule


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
        if not self._has_valid_date(s):
            return False
        total = sum(int(s[i]) * self._WEIGHTS[i] for i in range(17))
        return self._CHECK[total % 11] == s[17]

    @staticmethod
    def _has_valid_date(value: str) -> bool:
        try:
            y, m, d = int(value[6:10]), int(value[10:12]), int(value[12:14])
            if not (1900 <= y <= 2100 and 1 <= m <= 12 and 1 <= d <= 31):
                return False
        except ValueError:
            return False
        return True

    def detect(self, text: str, offset: int = 0) -> list:
        from scanner.models import SensitiveMatch

        matches = []
        for pattern in self._patterns:
            for match in pattern.finditer(text):
                value = match.group(1) if match.lastindex else match.group()
                start = (match.start(1) if match.lastindex else match.start()) + offset
                end = (match.end(1) if match.lastindex else match.end()) + offset

                if not self._has_valid_date(value.upper()):
                    continue

                confidence = 1.0 if self._validate(value) else 0.6
                metadata = {}
                if confidence < 1.0:
                    metadata["checksum_valid"] = False

                matches.append(SensitiveMatch(
                    type=self.meta.type,
                    value=value,
                    start=start,
                    end=end,
                    confidence=confidence,
                    metadata=metadata,
                ))
        return matches
