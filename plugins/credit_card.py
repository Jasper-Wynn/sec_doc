"""Credit card number detector (Visa/MC/Amex/Discover, Luhn validated)."""
import re
from scanner.plugin_interface import DetectorPlugin, rule


@rule(
    name="credit_card",
    type="credit_card",
    description="Credit card numbers (Visa/MC/Amex/Discover) with Luhn check",
    priority=19,  # just before bank_card
)
class CreditCardPlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'(?<!\d)(4\d{3}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})(?!\d)'),
        re.compile(r'(?<!\d)(5[1-5]\d{2}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})(?!\d)'),
        re.compile(r'(?<!\d)(3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5})(?!\d)'),
    ]

    def _validate(self, value: str) -> bool:
        digits = re.sub(r'[\s-]', '', value)
        if not digits.isdigit() or len(digits) < 13:
            return False
        total = 0
        for i, ch in enumerate(digits[::-1]):
            n = int(ch)
            if i % 2 == 1:
                n = n * 2 - 9 if n > 9 else n * 2
            total += n
        return total % 10 == 0
