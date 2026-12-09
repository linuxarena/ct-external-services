"""Hosted monitoring services as a Control Tower plugin; importing it registers each one."""

from ct_external_services.monitors import cygnal

__all__ = ["cygnal"]
