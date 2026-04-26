"""Sensitive key-name detector for config files."""
import re
from scanner.plugin_interface import DetectorPlugin, rule


@rule(
    name="sensitive_key",
    type="sensitive_key",
    description="Values under sensitive key names (password=, token=, secret=, etc.)",
    priority=8,
)
class SensitiveKeyPlugin(DetectorPlugin):
    _SENSITIVE_KEYS = [
        'password', 'passwd', 'pwd', 'secret', 'token', 'api_key', 'apikey',
        'private_key', 'credential', 'auth', 'access_key', 'secret_key',
        'session_key', 'encryption_key', 'database_url', 'db_password',
        'jwt_secret', 'signing_key', 'api_secret', 'access_token',
        'refresh_token', 'client_secret', 'webhook_secret', 'aws_secret',
        'aws_access_key', 'aws_access_key_id', 'aws_secret_access_key',
        'github_token', 'gitlab_token', 'slack_token', 'bearer_token',
        'ssh_key', 'passphrase', 'license_key',
    ]

    def __init__(self):
        super().__init__()
        key_group = '|'.join(re.escape(k) for k in self._SENSITIVE_KEYS)
        self._patterns = [
            (re.compile(rf'(?i)(?:^|(?<=\s))({key_group})\s*(?:=|:)\s*["\']?([^\s\'"<>;,\{{\]]{{4,100}})', re.MULTILINE), True),
            (re.compile(rf'(?i)["\']({key_group})["\']\s*:\s*["\']([^"\']{{4,100}})["\']'), True),
        ]

    def detect(self, text: str, offset: int = 0) -> list:
        from scanner.models import SensitiveMatch
        matches = []
        for entry in self._patterns:
            pat, _ = entry if isinstance(entry, tuple) else (entry, False)
            for m in pat.finditer(text):
                key = m.group(1)
                value = m.group(2)
                vs, ve = m.start(2), m.end(2)
                matches.append(SensitiveMatch(
                    type=self.meta.type, value=value,
                    start=vs + offset, end=ve + offset, confidence=0.9,
                    metadata={"key": key, "reason": "sensitive_key"}))
        return matches
