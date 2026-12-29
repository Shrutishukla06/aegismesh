"""SQLAlchemy engine/session setup and ordered, repeatable schema migrations."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from aegis_backend.time_utils import as_utc, utcnow


class Base(DeclarativeBase):
    """Declarative base for all backend tables."""


# M1-M6 tables. Migration 1 creates them if missing and records the baseline on
# databases that already have them, preserving all existing rows untouched.
BASELINE_TABLE_NAMES: tuple[str, ...] = (
    "nodes",
    "events",
    "detections",
    "threat_reports",
    "mitigation_approvals",
    "mitigation_audit_events",
)

# M7 adds only new tables/constraints; no existing M6 column is rewritten.
M7_TABLE_NAMES: tuple[str, ...] = (
    "mitigation_operations",
    "mitigation_operation_attempts",
    "mitigation_lifecycle_transitions",
)


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[Connection], None]


def _metadata():
    # Importing models registers every table on Base.metadata.
    from aegis_backend import models

    return models, Base.metadata


def _create_named_tables(connection: Connection, names: Sequence[str]) -> None:
    _models, metadata = _metadata()
    tables = [metadata.tables[name] for name in names]
    metadata.create_all(bind=connection, tables=tables, checkfirst=True)


def _migration_1_baseline(connection: Connection) -> None:
    _create_named_tables(connection, BASELINE_TABLE_NAMES)


def _migration_2_mitigation_orchestration(connection: Connection) -> None:
    _create_named_tables(connection, M7_TABLE_NAMES)


DEFAULT_MIGRATIONS: tuple[Migration, ...] = (
    Migration(1, "baseline_m1_m6", _migration_1_baseline),
    Migration(2, "m7_mitigation_orchestration", _migration_2_mitigation_orchestration),
)


def _ensure_sqlite_directory(database_url: str) -> None:
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":
        return
    if not url.database or url.database == ":memory:":
        return
    Path(url.database).expanduser().parent.mkdir(parents=True, exist_ok=True)


def create_db_engine(database_url: str) -> Engine:
    _ensure_sqlite_directory(database_url)
    url = make_url(database_url)
    kwargs: dict[str, object] = {"pool_pre_ping": True}
    if url.get_backend_name() == "sqlite":
        kwargs["connect_args"] = {"check_same_thread": False}
    return create_engine(database_url, **kwargs)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def applied_migration_versions(engine: Engine) -> list[int]:
    models, _metadata_obj = _metadata()
    with engine.connect() as connection:
        rows = connection.execute(
            select(models.SchemaMigration.version).order_by(models.SchemaMigration.version)
        ).all()
    return [int(row[0]) for row in rows]


def run_migrations(
    engine: Engine, migrations: Sequence[Migration] | None = None
) -> list[int]:
    """Apply ordered migrations inside transactions, recording each success.

    Re-running is a no-op for applied versions.  A failed migration rolls back
    its transaction so no partial marker is recorded; table creation is also
    idempotent (checkfirst), so an externally interrupted DDL attempt can be
    safely retried.
    """

    models, _metadata_obj = _metadata()
    migrations = DEFAULT_MIGRATIONS if migrations is None else tuple(migrations)

    with engine.begin() as connection:
        models.SchemaMigration.__table__.create(bind=connection, checkfirst=True)

    applied_versions = set(applied_migration_versions(engine))
    newly_applied: list[int] = []
    for migration in sorted(migrations, key=lambda item: item.version):
        if migration.version in applied_versions:
            continue
        # Each migration and its marker commit atomically.
        with engine.begin() as connection:
            existing = connection.execute(
                select(models.SchemaMigration.version).where(
                    models.SchemaMigration.version == migration.version
                )
            ).first()
            if existing is not None:
                continue
            migration.apply(connection)
            connection.execute(
                models.SchemaMigration.__table__.insert().values(
                    version=migration.version,
                    name=migration.name,
                    applied_at=utcnow(),
                )
            )
        newly_applied.append(migration.version)
    return newly_applied


def init_db(engine: Engine) -> None:
    run_migrations(engine)
