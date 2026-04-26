"""CLI interface for document scanning and redaction."""

import os
import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.table import Table

from file_dispatcher import process_file, get_handler, FILE_TYPE_MAP
from report_generator import ReportGenerator
from scanner.engine import ScannerEngine, create_default_engine

console = Console()

REDACTION_STRATEGIES = ['mask', 'full', 'partial', 'hash']
REPORT_FORMATS = ['json', 'text']

DEFAULT_EXCLUDE = ['.git', '__pycache__', 'node_modules', '.venv', 'venv']


@click.group()
@click.version_option(version='1.0.0')
def cli():
    """Sensitive Document Scanner and Redactor."""
    pass


@cli.command()
@click.argument('input_path', type=click.Path(exists=True))
@click.option('--output-dir', '-o', type=click.Path(), default=None, help='Output directory for reports')
@click.option('--report-format', type=click.Choice(REPORT_FORMATS), default='json', help='Report format')
@click.option('--recursive', '-r', is_flag=True, help='Recursively scan directories')
@click.option('--exclude', multiple=True, default=DEFAULT_EXCLUDE, help='Patterns to exclude')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def scan(input_path, output_dir, report_format, recursive, exclude, verbose):
    """Scan documents and report sensitive information (dry run)."""
    input_path = Path(input_path)
    output_dir = Path(output_dir) if output_dir else input_path.parent if input_path.is_file() else input_path

    engine = create_default_engine()
    report_gen = ReportGenerator(format=report_format)
    files = _collect_files(input_path, recursive, exclude)

    if not files:
        console.print("[yellow]No supported files found.[/yellow]")
        return

    results = []
    for fp in files:
        fp = Path(fp)
        if verbose:
            console.print(f"  [dim]Scanning: {fp}[/dim]")
        try:
            _, report = process_file(fp, engine, 'mask', output_dir)
            results.append(_build_result(fp, report=report))
            if report.get('error') and verbose:
                console.print(f"  [red]Error: {report['error']}[/red]")
        except Exception as e:
            if verbose:
                console.print(f"  [red]Error: {e}[/red]")
            results.append(_build_result(fp, error=str(e)))

    _display_summary(results, report_gen, output_dir, report_format)


@cli.command()
@click.argument('input_path', type=click.Path(exists=True))
@click.option('--output-dir', '-o', type=click.Path(), default=None, help='Output directory')
@click.option('--strategy', '-s', type=click.Choice(REDACTION_STRATEGIES), default='mask', help='Redaction strategy')
@click.option('--report-format', type=click.Choice(REPORT_FORMATS), default='json', help='Report format')
@click.option('--recursive', '-r', is_flag=True, help='Recursively scan directories')
@click.option('--exclude', multiple=True, default=DEFAULT_EXCLUDE, help='Patterns to exclude')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def redact(input_path, output_dir, strategy, report_format, recursive, exclude, verbose):
    """Scan and redact sensitive information from documents."""
    input_path = Path(input_path)

    if input_path.is_file():
        default_out = input_path.parent
    else:
        default_out = Path(str(input_path) + "_redacted")

    output_dir = Path(output_dir) if output_dir else default_out
    output_dir.mkdir(parents=True, exist_ok=True)

    engine = create_default_engine()
    report_gen = ReportGenerator(format=report_format)
    files = _collect_files(input_path, recursive, exclude)

    if not files:
        console.print("[yellow]No supported files found.[/yellow]")
        return

    results = []
    for fp in files:
        fp = Path(fp)
        if verbose:
            console.print(f"  [dim]Processing: {fp}[/dim]")
        try:
            redacted_path, report = process_file(fp, engine, strategy, output_dir)
            results.append(_build_result(fp, redacted_path=redacted_path, report=report))
            if verbose and redacted_path:
                console.print(f"  [green]  -> {redacted_path}[/green]")
            elif report.get('error') and verbose:
                console.print(f"  [red]Error: {report['error']}[/red]")
        except Exception as e:
            if verbose:
                console.print(f"  [red]Error: {e}[/red]")
            results.append(_build_result(fp, error=str(e)))

    _display_summary(results, report_gen, output_dir, report_format)


def _collect_files(input_path: Path, recursive: bool, exclude: tuple) -> list:
    files = []
    excl = set(exclude)

    if input_path.is_file():
        return [input_path]

    if recursive:
        for root, dirs, filenames in os.walk(input_path):
            dirs[:] = [d for d in dirs if not any(p in d for p in excl)]
            for fn in filenames:
                fp = Path(root) / fn
                if fp.suffix.lower() in FILE_TYPE_MAP and not any(p in str(fp) for p in excl):
                    files.append(fp)
    else:
        for item in input_path.iterdir():
            if item.is_file() and item.suffix.lower() in FILE_TYPE_MAP:
                if not any(p in str(item) for p in excl):
                    files.append(item)

    return sorted(files)


def _build_result(file_path: Path, redacted_path=None, report=None, error: str = None) -> dict:
    report = report or {}
    error = error or report.get('error')
    result = {
        'file': str(file_path),
        'redacted_file': str(redacted_path) if redacted_path else report.get('redacted_file'),
        'matches': report.get('matches', []),
        'status': 'error' if error else 'success',
    }
    if error:
        result['error'] = error
    return result


def _display_summary(results, report_gen, output_dir, report_format):
    total = len(results)
    with_matches = sum(1 for r in results if r.get('matches'))
    total_findings = sum(len(r.get('matches', [])) for r in results)

    table = Table(title="Summary", show_header=True, header_style="bold magenta")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Files processed", str(total))
    table.add_row("Files with findings", str(with_matches))
    table.add_row("Total findings", str(total_findings))
    console.print(table)

    if with_matches > 0:
        by_type = {}
        for r in results:
            for m in r.get('matches', []):
                t = m.get('type', 'unknown')
                by_type[t] = by_type.get(t, 0) + 1
        if by_type:
            tt = Table(title="By Type", show_header=True)
            tt.add_column("Type", style="cyan")
            tt.add_column("Count", style="yellow")
            for t, c in sorted(by_type.items(), key=lambda x: -x[1]):
                tt.add_row(t, str(c))
            console.print(tt)

    report_path = report_gen.generate_report(results, output_dir)
    console.print(f"\n[green]Report saved: {report_path}[/green]")


if __name__ == '__main__':
    cli()
