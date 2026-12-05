"""Shared safe setup for admin lifecycle command line entry points."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import Any

from sqlalchemy.engine import make_url

from app.config import Settings
from app.db.engine import create_db_engine
from app.db.identity import DatabaseUnitOfWorkFactory


def local_dependencies(provider_factory: str):
    """Load an explicitly configured provider adapter and enforce a local DB target."""
    settings = Settings()
    url = settings.database_url.get_secret_value()
    parsed = make_url(url)
    if parsed.drivername.startswith("sqlite"):
        pass
    elif parsed.drivername.startswith("postgresql") and parsed.host in {
        "localhost",
        "127.0.0.1",
        "::1",
    }:
        pass
    else:
        raise ValueError("Admin lifecycle commands only allow SQLite or loopback PostgreSQL.")
    module_name, separator, attribute = provider_factory.partition(":")
    if not separator or not module_name or not attribute:
        raise ValueError("Provider factory must use module:function syntax.")
    factory: Callable[[], Any] = getattr(importlib.import_module(module_name), attribute)
    engine = create_db_engine(url)
    return DatabaseUnitOfWorkFactory(engine), factory(), engine
