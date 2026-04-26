"""CLI interface for document scanning and redaction."""

import os
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from file_dispatcher import get_supported_extensions, process_file
from report_generator import ReportGenerator
from scanner.engine import create_default_engine

console = Console()


def _redaction_strategies() -> list[str]:
    return ['mask', 'full', 'partial', 'hash']


def _report_formats() -> list[str]:
    return ['json', 'text']


def _default_exclude() -> list[str]:
    return ['.git', '__pycache__', 'node_modules', '.venv', 'venv']


@click.group()
@click.version_option(version='1.0.0')
def cli():
    """Sensitive Document Scanner and Redactor."""
    pass


@cli.command()
@click.argument('input_path', type=click.Path(exists=True))
@click.option('--output-dir', '-o', type=click.Path(), default=None, help='Output directory for reports')
@click.option('--report-format', type=click.Choice(_report_formats()), default='json', help='Report format')
@click.option('--recursive', '-r', is_flag=True, help='Recursively scan directories')
@click.option('--exclude', multiple=True, default=_default_exclude(), help='Patterns to exclude')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def scan(input_path, output_dir, report_format, recursive, exclude, verbose):
    """Scan documents and report sensitive information (dry run)."""
    input_path = Path(input_path)
    output_dir = Path(output_dir) if output_dir else input_path.parent if input_path.is_file() else input_path
    _run_command(
        input_path=input_path,
        output_dir=output_dir,
        strategy='mask',
        report_format=report_format,
        recursive=recursive,
        exclude=exclude,
        verbose=verbose,
        action_label="Scanning",
    )


@cli.command()
@click.argument('input_path', type=click.Path(exists=True))
@click.option('--output-dir', '-o', type=click.Path(), default=None, help='Output directory')
@click.option('--strategy', '-s', type=click.Choice(_redaction_strategies()), default='mask', help='Redaction strategy')
@click.option('--report-format', type=click.Choice(_report_formats()), default='json', help='Report format')
@click.option('--recursive', '-r', is_flag=True, help='Recursively scan directories')
@click.option('--exclude', multiple=True, default=_default_exclude(), help='Patterns to exclude')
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
    _run_command(
        input_path=input_path,
        output_dir=output_dir,
        strategy=strategy,
        report_format=report_format,
        recursive=recursive,
        exclude=exclude,
        verbose=verbose,
        action_label="Processing",
    )


def _collect_files(input_path: Path, recursive: bool, exclude: tuple) -> list:
    files = []
    excl = set(exclude)
    supported_extensions = set(get_supported_extensions())

    if input_path.is_file():
        return [input_path]

    if recursive:
        for root, dirs, filenames in os.walk(input_path):
            dirs[:] = [d for d in dirs if not any(p in d for p in excl)]
            for fn in filenames:
                fp = Path(root) / fn
                if fp.suffix.lower() in supported_extensions and not any(p in str(fp) for p in excl):
                    files.append(fp)
    else:
        for item in input_path.iterdir():
            if item.is_file() and item.suffix.lower() in supported_extensions:
                if not any(p in str(item) for p in excl):
                    files.append(item)

    return sorted(files)

def _run_command(input_path: Path, output_dir: Path, strategy: str, report_format: str,
                 recursive: bool, exclude: tuple, verbose: bool, action_label: str) -> None:
    engine = create_default_engine()
    report_gen = ReportGenerator(format=report_format)
    files = _collect_files(input_path, recursive, exclude)
    if not files:
        console.print("[yellow]No supported files found.[/yellow]")
        return

    results = [_process_path(Path(file_path), engine, strategy, output_dir, verbose, action_label)
               for file_path in files]
    _display_summary(results, report_gen, output_dir)


def _process_path(file_path: Path, engine, strategy: str, output_dir: Path, verbose: bool,
                  action_label: str) -> dict:
    if verbose:
        console.print(f"  [dim]{action_label}: {file_path}[/dim]")
    try:
        redacted_path, report = process_file(file_path, engine, strategy, output_dir)
        result = _build_result(file_path, redacted_path=redacted_path, report=report)
        if verbose and redacted_path:
            console.print(f"  [green]  -> {redacted_path}[/green]")
        elif verbose and report.get('error'):
            console.print(f"  [red]Error: {report['error']}[/red]")
        return result
    except Exception as exc:
        if verbose:
            console.print(f"  [red]Error: {exc}[/red]")
        return _build_result(file_path, error=str(exc))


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


def _display_summary(results, report_gen, output_dir):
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
