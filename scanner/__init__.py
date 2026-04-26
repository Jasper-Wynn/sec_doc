"""Sensitive Information Scanner - fully plugin-driven."""

from scanner.models import (
    SensitiveMatch, ScanResult, ScanStats,
    RedactionReport, RedactionDetail, RedactionStrategy,
)
from scanner.plugin_interface import DetectorPlugin, PluginLoader, PluginMeta, rule
from scanner.engine import ScannerEngine, create_default_engine

__version__ = '0.3.0'
