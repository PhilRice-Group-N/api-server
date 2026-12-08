"""Connection guard for PostgreSQL provisioning commands."""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from pathlib import Path

import psycopg

from app.db.engine import parse_database_url

_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
_ROUTING_ENV = {
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGDATABASE",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGSYSCONFDIR",
    "PGOPTIONS",
    "PGTARGETSESSIONATTRS",
    "PGLOADBALANCEHOSTS",
}


class ProvisioningError(RuntimeError):
    """Safe provisioning diagnostic that contains no user input or secrets."""


def _hosted_tls_options(query: Mapping[str, str | tuple[str, ...]]) -> dict[str, str]:
    if query.keys() - {"sslmode", "sslrootcert"}:
        raise ProvisioningError("Hosted provisioning only accepts sslmode and sslrootcert options.")
    if query.get("sslmode") != "verify-full":
        raise ProvisioningError("Hosted provisioning requires sslmode=verify-full.")
    root_cert = query.get("sslrootcert")
    if isinstance(root_cert, str) and root_cert:
        path = Path(root_cert).absolute()
        if path.is_file() and os.access(path, os.R_OK):
            # libpq can prefer GSS encryption even with sslmode=verify-full.
            return {"sslmode": "verify-full", "sslrootcert": str(path), "gssencmode": "disable"}
    raise ProvisioningError("Hosted provisioning requires a readable sslrootcert file in the URL.")


def validate_local_target(
    database_url: str, *, hosted: bool = False, authorization_ref: str | None = None
):
    """Reject libpq overrides and prove a PostgreSQL URL targets loopback or hosted TLS."""
    if hosted:
        if not authorization_ref or not authorization_ref.strip():
            raise ProvisioningError("Hosted provisioning requires a non-empty --authorization-ref.")
        routing_env = _ROUTING_ENV | {"PGLOADBALANCEHOSTS"}
        if "PGSERVICE" in os.environ or any(os.environ.get(name, "") for name in routing_env):
            raise ProvisioningError(
                "Unset libpq connection override variables before provisioning."
            )
        if "%00" in database_url:
            # A URL-encoded NUL can truncate the connection string passed to libpq.
            raise ProvisioningError("Hosted provisioning refuses NUL bytes in the database URL.")
        url = parse_database_url(database_url)
        port = url.port or 5432
        if (
            url.drivername != "postgresql+psycopg"
            or not url.host
            or "," in url.host
            or not url.database
            or not url.username
        ):
            raise ProvisioningError("Supply an explicit PostgreSQL URL with a single host.")
        return url, port, _hosted_tls_options(url.query)
    if any(os.environ.get(name, "").strip() for name in _ROUTING_ENV):
        raise ProvisioningError("Unset libpq connection override variables before provisioning.")
    url = parse_database_url(database_url)
    port = url.port or 5432
    if url.drivername != "postgresql+psycopg" or url.query or url.host not in _LOOPBACK_HOSTS:
        raise ProvisioningError("Supply an explicit loopback PostgreSQL URL without query options.")
    if not url.database or not url.username:
        raise ProvisioningError("Supply an explicit loopback PostgreSQL URL without query options.")
    addresses = {
        ipaddress.ip_address(info[4][0])
        for info in socket.getaddrinfo(url.host, port, type=socket.SOCK_STREAM)
    }
    if not addresses or not all(address.is_loopback for address in addresses):
        raise ProvisioningError("The database host must resolve exclusively to loopback addresses.")
    address = min(addresses, key=lambda item: (item.version, int(item)))
    return url, port, address


@contextmanager
def local_connection(
    database_url: str, *, hosted: bool = False, authorization_ref: str | None = None
) -> Iterator[psycopg.Connection]:
    """Validate the URL and live endpoint before any operator statement."""
    if hosted:
        url, port, options = validate_local_target(
            database_url, hosted=True, authorization_ref=authorization_ref
        )
    else:
        url, port, address = validate_local_target(database_url)
        # Pin a verified address to prevent another resolution when libpq connects.
        options = {"hostaddr": str(address)}
    with ExitStack() as stack:
        if hosted:
            # The driver can log the endpoint and server-supplied diagnostic text.
            logger = logging.getLogger("psycopg")
            stack.callback(setattr, logger, "disabled", logger.disabled)
            logger.disabled = True
        conn = stack.enter_context(
            psycopg.connect(
                host=url.host,
                port=port,
                dbname=url.database,
                user=url.username,
                password=url.password or "",
                connect_timeout=3,
                **options,
            )
        )
        if (
            (not hosted and not ipaddress.ip_address(conn.info.hostaddr).is_loopback)
            or conn.info.port != port
            or conn.info.dbname != url.database
            or conn.execute("SELECT current_database()").fetchone() != (url.database,)
        ):
            target = "hosted" if hosted else "local"
            raise ProvisioningError(
                f"The live database connection does not match the {target} target."
            )
        # Close the read-only endpoint check before any provisioning transaction.
        conn.rollback()
        yield conn
