# SecDoc

<p align="center">
  <strong>Multi-format sensitive information scanner and redaction tool</strong>
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#installation">Installation</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#supported-formats">Supported Formats</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#contributing">Contributing</a>
</p>

<p align="center">
  <a href="README.zh-CN.md">🇨🇳 中文文档</a>
</p>

---

## Features

- **Multi-format support** — Scan and redact sensitive data in plain text, config files (JSON, YAML, TOML, INI, ENV), source code, and Office documents (DOCX, XLSX, PPTX).
- **Plugin-based detection** — Extensible rule engine with built-in recognizers for phone numbers, ID cards, bank cards, API keys, passwords, JWT tokens, URLs, and more.
- **Structured field awareness** — Detects and redacts entire values in key-value pairs like `password=xxx`, `API_KEY=xxx`, or `"jwt_secret": "xxx"`, not just partial substrings.
- **Presidio integration** — Bridges [Microsoft Presidio](https://microsoft.github.io/presidio/) built-in recognizers with custom plugins for comprehensive coverage.
- **Multiple redaction strategies** — `mask`, `full`, `partial`, `hash`, and `replace`.
- **Rich CLI output** — Beautiful terminal tables and detailed JSON/text reports.
- **Zero-config defaults** — Works out of the box with sensible defaults; fully configurable when needed.

## Installation

### Requirements

- Python 3.10+

### From source

```bash
git clone https://github.com/Jasper-Wynn/sec_doc.git
cd sec_doc
pip install -r requirements.txt
```

> **Optional spaCy model** — SecDoc works out of the box without any spaCy model. If you want **PERSON** and **LOCATION** detection, install a small English model:
> ```bash
> python -m spacy download en_core_web_sm
> ```

## Quick Start

### Scan (dry-run)

```bash
python main.py scan tests/fixtures -r -v
```

### Redact

```bash
python main.py redact tests/fixtures -o ./redacted -r -s mask -v
```

### Options

| Option | Description |
|--------|-------------|
| `-o, --output-dir` | Output directory for redacted files and reports |
| `-s, --strategy` | Redaction strategy: `mask` (default), `full`, `partial`, `hash` |
| `-r, --recursive` | Recursively scan directories |
| `-v, --verbose` | Show per-file progress |
| `--report-format` | Report format: `json` (default) or `text` |

## Supported Formats

| Category | Extensions |
|----------|------------|
| Plain text | `.txt`, `.md`, `.log`, `.csv` |
| Config | `.json`, `.yaml`, `.yml`, `.toml`, `.ini`, `.cfg`, `.env` |
| Source code | `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.java`, `.go`, `.rs`, `.c`, `.cpp`, `.cc`, `.cxx`, `.h`, `.hpp`, `.sh`, `.bash` |
| Office | `.docx`, `.xlsx`, `.pptx` |

## Redaction Strategies

- **mask** — Keep a few leading and trailing characters, mask the middle (e.g., `abc***xyz`).
- **full** — Replace the entire value with asterisks.
- **partial** — Keep first 2 and last 2 characters.
- **hash** — Replace with a short SHA-256 digest.
- **replace** — Replace with `[TYPE_REDACTED]`.

For structured key-value fields (e.g., `password`, `api_key`), the entire value is always fully redacted regardless of strategy, to prevent any information leakage.

## Architecture

```mermaid
flowchart TD
    CLI["cli.py / main.py"]
    Dispatcher["file_dispatcher.py"]
    Handlers["handlers/*"]
    Engine["scanner/presidio_engine.py"]
    Plugins["plugins/*"]
    Reports["report_generator.py"]

    CLI --> Dispatcher
    CLI --> Reports
    Dispatcher --> Handlers
    Handlers --> Engine
    Engine --> Plugins
```

- **CLI layer** — `cli.py` provides `scan` and `redact` commands.
- **Dispatcher** — `file_dispatcher.py` routes files to the correct handler based on extension.
- **Handlers** — Format-specific parsing and redaction for each file type.
- **Engine** — `scanner/presidio_engine.py` orchestrates Presidio analyzers and custom plugins.
- **Plugins** — Rule-based detectors in `plugins/`.

For more details, see:

- [docs/architecture.md](docs/architecture.md)
- [docs/extension_guide.md](docs/extension_guide.md)
- [docs/testing.md](docs/testing.md)

## Extending SecDoc

### Add a new plugin

Create a file in `plugins/`:

```python
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(name="my_secret", type="my_secret", description="My secret pattern", priority=50)
class MySecretPlugin(DetectorPlugin):
    _patterns = [re.compile(r'my_[A-Za-z0-9]{16,}')]
```

See [docs/extension_guide.md](docs/extension_guide.md) for full details.

## Testing

```bash
# Run all fixtures
python scripts/run_fixture_redact.py

# Run unit tests
python -m unittest tests.test_redaction_behavior
```

## Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

This project is licensed under the [MIT License](LICENSE).
