"""Database-owned millisecond clock for live lease decisions."""

from sqlalchemy import BigInteger
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement


class db_now_ms(FunctionElement):
    type = BigInteger()
    inherit_cache = True


@compiles(db_now_ms, "postgresql")
def _pg_now(_element, _compiler, **_kwargs):
    return "CAST(floor(extract(epoch FROM clock_timestamp()) * 1000) AS BIGINT)"


@compiles(db_now_ms, "sqlite")
def _sqlite_now(_element, _compiler, **_kwargs):
    return "CAST(round((julianday('now') - 2440587.5) * 86400000) AS INTEGER)"
