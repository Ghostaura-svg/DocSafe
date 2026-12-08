"""Alembic environment wired to application settings and model metadata."""

import importlib
import pkgutil

from alembic import context
from sqlalchemy import engine_from_config, pool

from app import models
from app.core.config import settings
from app.database.base import Base

config = context.config

# Import model modules before Alembic reads metadata so future model tables are
# registered automatically when modules are added under app.models.
for module in pkgutil.iter_modules(models.__path__, f"{models.__name__}."):
    importlib.import_module(module.name)

target_metadata = Base.metadata

# Alembic's ConfigParser treats '%' specially, so escape URL-encoded characters.
config.set_main_option("sqlalchemy.url", settings.database_url.replace("%", "%%"))


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
