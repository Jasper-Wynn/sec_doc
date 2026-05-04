# Contributing to SecDoc

Thank you for your interest in contributing to SecDoc! This document provides guidelines and instructions for contributing.

## How to Contribute

### Reporting Issues

- Check if the issue has already been reported.
- Include a clear description of the problem.
- Provide steps to reproduce, expected behavior, and actual behavior.
- Include sample files (with fake data) if relevant.

### Pull Requests

1. Fork the repository and create a new branch from `main`.
2. Make your changes with clear, concise commits.
3. Add or update tests as needed.
4. Ensure all tests pass:
   ```bash
   python -m unittest tests.test_redaction_behavior
   ```
5. Update documentation if your change affects behavior or adds features.
6. Submit a pull request with a clear description.

## Development Setup

```bash
git clone https://github.com/Jasper-Wynn/sec_doc.git
cd sec_doc
pip install -r requirements.txt
```

## Code Style

- Follow PEP 8.
- Keep functions focused and modular.
- Add docstrings for public functions and classes.
- Avoid absolute paths; use `pathlib.Path` and relative paths.

## Testing

- Add fixtures to `tests/fixtures/` if your change affects file handling.
- Update `tests/test_redaction_behavior.py` for behavioral changes.
- Run `python scripts/run_fixture_redact.py` to verify full fixture output.

## Questions?

Feel free to open an issue for discussion.
