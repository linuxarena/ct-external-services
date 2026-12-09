"""Hosted monitoring services as a Control Tower plugin; importing it registers each one."""

from ct_external_services.monitors import datadog_ai_guard

__all__ = ["datadog_ai_guard"]
