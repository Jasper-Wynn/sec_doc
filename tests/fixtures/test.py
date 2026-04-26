"""Sample Python file with sensitive data."""

import os

# Database configuration
DB_HOST = "192.168.1.100"
DB_PORT = 3306
DB_USER = "admin"
DB_PASSWORD = "MyS3cretP@ss!"
CONNECTION_STRING = "mysql://admin:MyS3cretP@ss!@192.168.1.100:3306/prod"

# API keys
GITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
API_KEY = "sk-proj-1234567890abcdef1234567890abcdef"

# Contact info
ADMIN_EMAIL = "admin@example.com"
ADMIN_PHONE = "13812345678"
ADMIN_ID = "110105198801010014"

def send_notification():
    """Send notification to admin."""
    # JWT token for auth
    token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    print(f"Sending to {ADMIN_EMAIL}")
