# Refactor Plan

## Goal

Deliver a cleaned-up, easier-to-debug codebase for `sec_doc` without weakening current redaction coverage.

## Constraints

- Preserve current fixture behavior unless a change clearly improves correctness.
- Prefer simpler control flow over clever abstractions.
- Keep plugin-driven detection intact.
- Prioritize correctness and maintainability over performance.
- Do all work on the current refactor branch and only commit locally.

## Work Items

### 1. Repository hygiene

- Add and keep a minimal `.gitignore`.
- Avoid committing generated cache files and manual run artifacts.

### 2. Handler layer cleanup

- Keep shared utilities in `handlers/common.py`.
- Remove duplicated scan/redact/process patterns across handlers.
- Keep structured key-value scanning behavior consistent between config and code handlers.
- Simplify office handlers without changing output behavior.

### 3. CLI and dispatch cleanup

- Reduce duplicated command execution flow in `cli.py`.
- Make handler registration explicit in `file_dispatcher.py`.
- Keep error reporting direct and visible.

### 4. Scanner and plugin cleanup

- Simplify `scanner/plugin_interface.py` helper flow.
- Simplify `scanner/presidio_engine.py` where safe.
- Preserve current exact-span dedup behavior and structured full-value masking behavior.
- Keep plugin APIs stable.

### 5. Reporting cleanup

- Remove duplicated reporting helpers and sorting logic.
- Keep report output format stable enough for manual inspection.

### 6. Remaining core cleanup

- Review `scanner/models.py`, `scanner/__init__.py`, `scanner/engine.py`, and `main.py`.
- Remove stale compatibility code only if it is clearly dead and not part of the current user flow.
- Tighten imports, naming, and helper boundaries.

### 7. Verification

- Run syntax checks for modified modules.
- Run full fixture redaction end-to-end.
- Spot check YAML and XLSX outputs because they previously regressed.

### 8. Final local commits

- Commit logical refactor chunks on the current refactor branch.
- Do not push.
