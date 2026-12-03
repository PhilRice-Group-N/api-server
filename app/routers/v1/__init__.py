"""Version 1 HTTP routers."""

from app.routers.v1.health import router as health_router

__all__ = ["health_router"]
