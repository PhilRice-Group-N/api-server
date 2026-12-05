"""Connection guard for local PostgreSQL provisioning commands."""

from __future__ import annotations

import ipaddress
import os
import socket
from collections.abc import Iterator
from contextlib import contextmanager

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
}


class ProvisioningError(RuntimeError):
    """Safe provisioning diagnostic that contains no user input or secrets."""


@contextmanager
def local_connection(database_url: str) -> Iterator[psycopg.Connection]:
    """Validate the URL and live endpoint before any operator statement."""
    if any(os.environ.get(name, "").strip() for name in _ROUTING_ENV):
        raise ProvisioningError("Unset libpq connection override variables before provisioning.")
    url = parse_database_url(database_url)
    if (
        url.drivername != "postgresql+psycopg"
        or url.query
        or url.host not in _LOOPBACK_HOSTS
        or not url.database
        or not url.username
    ):
        raise ProvisioningError("Supply an explicit loopback PostgreSQL URL without query options.")

    port = url.port or 5432
    addresses = {
        ipaddress.ip_address(info[4][0])
        for info in socket.getaddrinfo(url.host, port, type=socket.SOCK_STREAM)
    }
    if not addresses or not all(address.is_loopback for address in addresses):
        raise ProvisioningError("The database host must resolve exclusively to loopback addresses.")

    # Pin a verified address to prevent another resolution when libpq connects.
    address = min(addresses, key=lambda address: (address.version, int(address)))
    with psycopg.connect(
        host=url.host,
        hostaddr=str(address),
        port=port,
        dbname=url.database,
        user=url.username,
        password=url.password or "",
        connect_timeout=3,
    ) as conn:
        if (
            not ipaddress.ip_address(conn.info.hostaddr).is_loopback
            or conn.info.port != port
            or conn.info.dbname != url.database
            or conn.execute("SELECT current_database()").fetchone() != (url.database,)
        ):
            raise ProvisioningError("The live database connection does not match the local target.")
        yield conn
