"""Pluggable alert delivery sinks (Console, JSONL, future Telegram pre-moderation)."""

from trapwatch_ton.sinks.base import AlertSink
from trapwatch_ton.sinks.console import ConsoleSink
from trapwatch_ton.sinks.jsonl import JsonlSink

__all__ = ["AlertSink", "ConsoleSink", "JsonlSink"]
