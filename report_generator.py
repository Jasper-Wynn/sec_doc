"""Report generation for scan and redaction results."""
import json
from datetime import datetime
from pathlib import Path


class ReportGenerator:
    """Generate reports in various formats."""

    def __init__(self, format: str = 'json'):
        self.format = format

    def generate_report(self, results: list, output_dir: Path) -> Path:
        """Generate and save report to file."""
        now = datetime.now()
        timestamp = now.strftime('%Y%m%d_%H%M%S')
        output_dir.mkdir(parents=True, exist_ok=True)
        if self.format == 'json':
            return self._generate_json_report(results, output_dir, timestamp, now)
        return self._generate_text_report(results, output_dir, timestamp, now)

    def _generate_json_report(self, results: list, output_dir: Path, timestamp: str, now: datetime) -> Path:
        """Generate JSON format report."""
        stats = self._calculate_stats(results)
        report_data = {'timestamp': now.isoformat(), 'summary': stats, 'results': results}
        report_path = output_dir / f'report_{timestamp}.json'
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
        return report_path

    def _generate_text_report(self, results: list, output_dir: Path, timestamp: str, now: datetime) -> Path:
        """Generate human-readable text report."""
        stats = self._calculate_stats(results)
        report_path = output_dir / f'report_{timestamp}.txt'

        with open(report_path, 'w', encoding='utf-8') as f:
            f.write("=" * 60 + "\n")
            f.write("SENSITIVE DOCUMENT SCAN/REDACTION REPORT\n")
            f.write("=" * 60 + "\n")
            f.write(f"Generated: {now.strftime('%Y-%m-%d %H:%M:%S')}\n\n")

            f.write("SUMMARY\n")
            f.write("-" * 40 + "\n")
            f.write(f"Total files processed: {stats['total_files']}\n")
            f.write(f"Files with findings: {stats['files_with_matches']}\n")
            f.write(f"Total findings: {stats['total_matches']}\n")
            f.write(f"Successful redactions: {stats.get('successful_redactions', 'N/A')}\n")
            f.write(f"Errors: {stats.get('errors', 0)}\n\n")

            if stats.get('by_type'):
                f.write("FINDINGS BY TYPE\n")
                f.write("-" * 40 + "\n")
                for info_type, count in self._sorted_type_counts(stats['by_type']):
                    f.write(f"  {info_type}: {count}\n")
                f.write("\n")

            if stats.get('by_file'):
                f.write("FILES WITH MOST FINDINGS\n")
                f.write("-" * 40 + "\n")
                for file_info in self._sorted_file_counts(stats['by_file'])[:10]:
                    f.write(f"  {file_info['count']}: {file_info['file']}\n")
                f.write("\n")

            f.write("DETAILED RESULTS\n")
            f.write("-" * 40 + "\n")

            for result in results:
                f.write(f"\nFile: {result['file']}\n")
                f.write(f"  Status: {result.get('status', 'unknown')}")

                if result.get('redacted_file'):
                    f.write(f"\n  Redacted: {result['redacted_file']}")

                if result.get('error'):
                    f.write(f"\n  Error: {result['error']}")

                matches = result.get('matches', [])
                if matches:
                    f.write(f"\n  Findings: {len(matches)}")
                    self._write_match_details(f, matches)

                f.write("\n")

            f.write("\n" + "=" * 60 + "\n")

        return report_path

    def _calculate_stats(self, results: list) -> dict:
        """Calculate summary statistics from results."""
        stats = {
            'total_files': len(results),
            'files_with_matches': 0,
            'total_matches': 0,
            'errors': 0,
            'successful_redactions': 0,
            'by_type': {},
            'by_file': []
        }

        for result in results:
            if result.get('status') == 'error':
                stats['errors'] += 1
                continue

            if result.get('redacted_file'):
                stats['successful_redactions'] += 1

            matches = result.get('matches', [])

            if matches:
                stats['files_with_matches'] += 1
                stats['total_matches'] += len(matches)
                stats['by_file'].append({'file': result['file'], 'count': len(matches)})

            for match in matches:
                match_type = match.get('type', 'unknown')
                stats['by_type'][match_type] = stats['by_type'].get(match_type, 0) + 1

        return stats

    @staticmethod
    def _sorted_type_counts(by_type: dict):
        return sorted(by_type.items(), key=lambda item: -item[1])

    @staticmethod
    def _sorted_file_counts(by_file: list):
        return sorted(by_file, key=lambda item: -item['count'])

    @staticmethod
    def _write_match_details(handle, matches: list) -> None:
        for index, match in enumerate(matches[:20], 1):
            handle.write(f"\n    [{index}] Type: {match.get('type', 'unknown')}")
            if 'line' in match:
                handle.write(f" | Line: {match['line']}")
            if 'context' in match:
                context = match['context'][:50]
                handle.write(f" | Context: {context}...")

        if len(matches) > 20:
            handle.write(f"\n    ... and {len(matches) - 20} more")


def print_report_summary(report_path: Path):
    """Print a brief summary of a report to stdout."""
    if report_path.suffix == '.json':
        with open(report_path, 'r') as f:
            data = json.load(f)

        summary = data.get('summary', {})
        print(f"\nReport: {report_path}")
        print(f"  Files processed: {summary.get('total_files', 0)}")
        print(f"  Total findings: {summary.get('total_matches', 0)}")
        print(f"  Files with findings: {summary.get('files_with_matches', 0)}")
    else:
        with open(report_path, 'r') as f:
            lines = f.readlines()
            for line in lines[:30]:
                print(line.rstrip())
            if len(lines) > 30:
                print(f"\n... ({len(lines) - 30} more lines)")
