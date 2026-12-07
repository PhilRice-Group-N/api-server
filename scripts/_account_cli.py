"""Shared safe setup for admin lifecycle command line entry points."""

from __future__ import annotations

import importlib
import ipaddress
import logging
from collections.abc import Callable
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import make_url

from app.config import Settings
from app.db.engine import create_db_engine
from app.db.identity import DatabaseUnitOfWorkFactory
from app.integrations.supabase_auth_admin import SupabaseAuthAdmin
from scripts.local_postgres import ProvisioningError, validate_local_target


def local_dependencies(
    provider_factory: str,
    *,
    hosted: bool = False,
    authorization_ref: str | None = None,
):
    """Load an explicitly configured provider adapter and enforce a local or hosted DB target."""
    settings = Settings()
    url = settings.database_url.get_secret_value()
    parsed = make_url(url)
    hosted_options: dict[str, Any] | None = None
    hosted_port: int | None = None
    if hosted:
        try:
            _, hosted_port, hosted_options = validate_local_target(
                url, hosted=True, authorization_ref=authorization_ref
            )
        except ProvisioningError as exc:
            raise ValueError(f"Hosted bootstrap target validation failed: {exc}") from None
    elif parsed.drivername == "sqlite":
        if parsed.query:
            raise ValueError("Admin lifecycle commands only allow local SQLite.")
    elif parsed.drivername == "postgresql+psycopg":
        try:
            validate_local_target(url)
        except ProvisioningError:
            raise ValueError(
                "Admin lifecycle commands only allow SQLite or loopback PostgreSQL."
            ) from None
    else:
        raise ValueError("Admin lifecycle commands only allow SQLite or loopback PostgreSQL.")
    module_name, separator, attribute = provider_factory.partition(":")
    if not separator or not module_name or not attribute:
        raise ValueError("Provider factory must use module:function syntax.")
    factory: Callable[[], Any] = getattr(importlib.import_module(module_name), attribute)
    provider = factory()
    if hosted and not isinstance(provider, SupabaseAuthAdmin):
        raise ValueError("Hosted bootstrap requires SupabaseAuthAdmin.")
    if not settings.auth_issuer or provider.issuer != settings.auth_issuer:
        raise ValueError("Provider issuer must match the configured token issuer.")
    engine = create_db_engine(url, connect_args=hosted_options)
    if parsed.drivername == "postgresql+psycopg":
        psycopg_logger = logging.getLogger("psycopg") if hosted else None
        previous_disabled = psycopg_logger.disabled if psycopg_logger is not None else False
        if psycopg_logger is not None:
            # The driver can log the endpoint and server-supplied diagnostic text.
            psycopg_logger.disabled = True
        try:
            with engine.connect() as connection:
                live = connection.connection.driver_connection.info
                hostaddr = live.hostaddr
                if hosted and live.port != hosted_port:
                    raise ValueError(
                        "The live database connection is not the configured local target."
                    )
                if not hosted and (
                    not hostaddr
                    or not ipaddress.ip_address(hostaddr).is_loopback
                    or live.port != (parsed.port or 5432)
                ):
                    raise ValueError(
                        "The live database connection is not the configured local target."
                    )
                if (
                    live.dbname != parsed.database
                    or connection.execute(text("SELECT current_database()")).scalar_one()
                    != parsed.database
                ):
                    raise ValueError(
                        "The live database connection is not the configured local target."
                    )
        except Exception:
            engine.dispose()
            raise ValueError(
                "The live database connection is not the configured local target."
            ) from None
        finally:
            if psycopg_logger is not None:
                psycopg_logger.disabled = previous_disabled
    return DatabaseUnitOfWorkFactory(engine), provider, engine
