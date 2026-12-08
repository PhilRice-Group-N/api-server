"""Version 1 HTTP routers."""

from app.routers.v1.health import router as health_router
from app.routers.v1.pairs import router as pairs_router

__all__ = ["health_router", "pairs_router"]
