"""SpaCy model manager — downloads and loads models from a project-local path.

SecDoc uses a spaCy pipeline for NER-based detection (PERSON, LOCATION, etc.).
This module keeps the model inside the project directory so that:

1. Users don't need to manually run ``python -m spacy download ...``
2. The model path is explicit and configurable
3. The project is self-contained after the first run

Model metadata
--------------
Default model: ``en_core_web_sm``

* Size: ~15 MB
* Source: Explosion (https://explosion.ai)
* spaCy models hub: https://spacy.io/models/en
* License: MIT
* Pipeline components: tok2vec, tagger, parser, attribute_ruler, lemmatizer, ner
* Entities provided: PERSON, ORG, GPE (location), DATE_TIME, etc.

If you need higher accuracy you can switch to ``en_core_web_md`` (~40 MB)
or ``en_core_web_lg`` (~400 MB). Change ``DEFAULT_SPACY_MODEL`` below.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

import spacy
import spacy.cli
import spacy.util

logger = logging.getLogger(__name__)

# ── Configuration ──────────────────────────────────────────────────────

# Project-local directory where model data lives.
MODEL_DIR = Path(__file__).resolve().parents[1] / "models"

# Default lightweight English pipeline.
# Swap this for "en_core_web_md" or "en_core_web_lg" if you need more accuracy.
DEFAULT_SPACY_MODEL = "en_core_web_sm"

MODEL_METADATA = {
    "en_core_web_sm": {
        "name": "en_core_web_sm",
        "full_name": "English core web small",
        "size": "~15 MB",
        "source": "Explosion",
        "homepage": "https://spacy.io/models/en",
        "docs": "https://spacy.io/models/en#en_core_web_sm",
        "license": "MIT",
        "description": (
            "English pipeline optimized for CPU. "
            "Components: tok2vec, tagger, parser, senter, ner, attribute_ruler, lemmatizer."
        ),
        "entities": ["PERSON", "ORG", "GPE", "DATE_TIME", "NORP", "MONEY", "PRODUCT"],
    },
    "en_core_web_md": {
        "name": "en_core_web_md",
        "full_name": "English core web medium",
        "size": "~40 MB",
        "source": "Explosion",
        "homepage": "https://spacy.io/models/en",
        "docs": "https://spacy.io/models/en#en_core_web_md",
        "license": "MIT",
        "description": (
            "Medium-sized English pipeline with word vectors. "
            "Better accuracy than the small model at the cost of size."
        ),
        "entities": ["PERSON", "ORG", "GPE", "DATE_TIME", "NORP", "MONEY", "PRODUCT"],
    },
    "en_core_web_lg": {
        "name": "en_core_web_lg",
        "full_name": "English core web large",
        "size": "~400 MB",
        "source": "Explosion",
        "homepage": "https://spacy.io/models/en",
        "docs": "https://spacy.io/models/en#en_core_web_lg",
        "license": "MIT",
        "description": (
            "Large English pipeline with full word vectors. "
            "Best accuracy, recommended for production if disk is not a constraint."
        ),
        "entities": ["PERSON", "ORG", "GPE", "DATE_TIME", "NORP", "MONEY", "PRODUCT"],
    },
}


# ── Helpers ────────────────────────────────────────────────────────────

def _model_data_dir(package_path: Path, model_name: str) -> Optional[Path]:
    """Find the actual data directory inside a spaCy model package.

    spaCy model packages have a structure like::

        en_core_web_sm/
            __init__.py
            meta.json
            en_core_web_sm-3.8.0/
                config.cfg
                tokenizer/
                ...

    This returns the subdirectory that contains ``config.cfg``.
    """
    # Try the package root first.
    if (package_path / "config.cfg").exists():
        return package_path

    # Look for a versioned subdirectory.
    for child in package_path.iterdir():
        if child.is_dir() and (child / "config.cfg").exists():
            return child

    return None


def _copy_model_to_project(model_name: str) -> Path:
    """Copy an already-installed spaCy model into ``MODEL_DIR``."""
    src_package = Path(spacy.util.get_package_path(model_name))
    src_data = _model_data_dir(src_package, model_name)
    if src_data is None:
        raise RuntimeError(
            f"Could not find model data inside {src_package}. "
            "The installation may be corrupted."
        )

    dst = MODEL_DIR / model_name
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src_data, dst)
    logger.info("Copied model '%s' to %s", model_name, dst)
    return dst


def _install_via_spacy_cli(model_name: str) -> None:
    """Run ``python -m spacy download <model>`` in a subprocess.

    We use a subprocess so that the user's terminal sees progress output,
    and because spaCy's download function is designed for CLI usage.
    """
    logger.info("Downloading spaCy model '%s' ...", model_name)
    cmd = [sys.executable, "-m", "spacy", "download", model_name]
    result = subprocess.run(cmd, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"Failed to download spaCy model '{model_name}'.\n"
            f"You can try installing it manually:\n"
            f"  python -m spacy download {model_name}\n"
            f"Or switch to a different model in scanner/model_manager.py."
        )


# ── Public API ─────────────────────────────────────────────────────────

def ensure_model(model_name: str = DEFAULT_SPACY_MODEL) -> Path:
    """Make sure the requested model exists in ``MODEL_DIR``.

    If the model is already present locally, return its path immediately.
    Otherwise attempt to download it via spaCy's CLI and then copy the data
    into the project-local ``models/`` directory.
    """
    local_path = MODEL_DIR / model_name
    if local_path.exists() and (local_path / "config.cfg").exists():
        logger.debug("Model '%s' found at %s", model_name, local_path)
        return local_path

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    # If the model is already installed system-wide, just copy it over.
    if spacy.util.is_package(model_name):
        return _copy_model_to_project(model_name)

    # Otherwise download it first.
    _install_via_spacy_cli(model_name)

    # After installation the package should be importable.
    if not spacy.util.is_package(model_name):
        raise RuntimeError(
            f"Model '{model_name}' was downloaded but is still not available. "
            f"Try restarting your Python environment."
        )

    return _copy_model_to_project(model_name)


def load_model(model_name: str = DEFAULT_SPACY_MODEL) -> spacy.language.Language:
    """Load a spaCy model from the project-local ``models/`` directory.

    The model is downloaded automatically if it is missing.
    """
    model_path = ensure_model(model_name)
    logger.info("Loading spaCy model from %s", model_path)
    return spacy.util.load_model_from_path(model_path)


def get_model_info(model_name: str = DEFAULT_SPACY_MODEL) -> dict:
    """Return human-readable metadata for the given model."""
    info = MODEL_METADATA.get(model_name, {})
    local_path = MODEL_DIR / model_name
    installed = local_path.exists() and (local_path / "config.cfg").exists()
    return {
        **info,
        "local_path": str(local_path),
        "installed": installed,
    }
