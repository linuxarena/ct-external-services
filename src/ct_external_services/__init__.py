"""Hosted monitoring services as a Control Tower plugin; importing it registers each one."""

from ct_external_services.monitors import cygnal, datadog_ai_guard, promptguard

__all__ = ["cygnal", "datadog_ai_guard", "promptguard"]
