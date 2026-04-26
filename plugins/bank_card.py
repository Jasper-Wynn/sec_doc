"""Bank card number detector (16-19 digits, Luhn check)."""
import re
from scanner.plugin_interface import DetectorPlugin, PluginMeta, rule


@rule(
    name="bank_card",
    type="bank_card",
    description="Bank card numbers (16-19 digits) with Luhn validation",
    priority=20,
)
class BankCardPlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'(?<!\d)(\d{16,19})(?!\d)'),
        re.compile(r'(?<!\d)(\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]?\d{0,3})(?!\d)'),
    ]

    def _validate(self, value: str) -> bool:
        digits = re.sub(r'[\s-]', '', value)
        if not digits.isdigit() or not (16 <= len(digits) <= 19):
            return False
        total = 0
        for i, ch in enumerate(digits[::-1]):
            n = int(ch)
            if i % 2 == 1:
                n = n * 2 - 9 if n > 9 else n * 2
            total += n
        return total % 10 == 0
