import os
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text, create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sentinel.db")
# SQLAlchemy 2.1 defaults bare postgresql:// URLs to the psycopg v3 driver.
# This service ships psycopg2-binary, so make the driver explicit.
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql+psycopg2://" + DATABASE_URL[len("postgres://"):]
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = "postgresql+psycopg2://" + DATABASE_URL[len("postgresql://"):]
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), nullable=False, unique=True, index=True)
    display_name = Column(String(100), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="analyst")
    is_active = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    last_login_at = Column(DateTime, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String(100), nullable=False)
    target = Column(String(2048), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    target = Column(String(2048), nullable=False)
    target_type = Column(String(20), nullable=False)
    severity = Column(String(20), nullable=False)
    risk_score = Column(Integer, nullable=False)
    verdict = Column(String(100), nullable=False)
    signals = Column(Text, nullable=False)
    result_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)


def _ensure_columns() -> None:
    """Add newer nullable columns to databases created by earlier versions."""
    columns = {column["name"] for column in inspect(engine).get_columns("scans")}
    additions = {
        "user_id": "INTEGER",
        "result_json": "TEXT",
    }
    for name, column_type in additions.items():
        if name not in columns:
            with engine.begin() as connection:
                connection.execute(text(f"ALTER TABLE scans ADD COLUMN {name} {column_type}"))


def init_db():
    Base.metadata.create_all(bind=engine)
    _ensure_columns()
