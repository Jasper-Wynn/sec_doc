"""Scanner engine - delegates to Presidio-backed implementation."""

from scanner.presidio_engine import PresidioScannerEngine, create_default_engine

# Backward compatibility alias
ScannerEngine = PresidioScannerEngine

__all__ = ['ScannerEngine', 'PresidioScannerEngine', 'create_default_engine']
