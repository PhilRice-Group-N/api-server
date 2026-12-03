"""Application services (WG-1: health check service)."""

from app.services.health import get_health_status

__all__ = ["get_health_status"]
