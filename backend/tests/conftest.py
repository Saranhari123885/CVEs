"""Pytest configuration and isolated in-memory SQLite database fixtures."""

import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["SCHEDULER_ENABLED"] = "false"
os.environ["WHATSAPP_MODE"] = "mock"
os.environ["JWT_SECRET_KEY"] = "test-secret-key-at-least-32-bytes-long"

import app.database.session as db_mod  # noqa: E402
import app.main as main_mod  # noqa: E402
import app.services.bootstrap as boot_mod  # noqa: E402
from app.core.security import UserRole, create_access_token, hash_password  # noqa: E402
from app.database.session import Base, get_db  # noqa: E402
from app.models.system import User  # noqa: E402


@pytest.fixture()
def db_session(monkeypatch):
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    monkeypatch.setattr(db_mod, "engine", engine)
    monkeypatch.setattr(db_mod, "SessionLocal", TestingSession)
    monkeypatch.setattr(boot_mod, "engine", engine)
    monkeypatch.setattr(main_mod, "bootstrap_application", lambda db, auto_import_raw_inventory=False: boot_mod.bootstrap_application(db, auto_import_raw_inventory=False))

    Base.metadata.create_all(bind=engine)
    db = TestingSession()
    boot_mod.bootstrap_application(db, auto_import_raw_inventory=False)
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


@pytest.fixture()
def client(db_session):
    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    main_mod.app.dependency_overrides[get_db] = _override_get_db
    with TestClient(main_mod.app, raise_server_exceptions=False) as c:
        yield c
    main_mod.app.dependency_overrides.clear()


@pytest.fixture()
def auth_headers(db_session):
    """Create Admin, Analyst, and Auditor users and return JWT headers dict."""
    users = {
        "admin": ("test_admin", UserRole.ADMIN),
        "analyst": ("test_analyst", UserRole.ANALYST),
        "auditor": ("test_auditor", UserRole.AUDITOR),
    }
    headers = {}
    for key, (uname, role) in users.items():
        u = User(
            username=uname,
            email=f"{uname}@test.internal",
            password_hash=hash_password("StrongPass123!"),
            role=role,
            is_active=True,
        )
        db_session.add(u)
        db_session.flush()
        tok = create_access_token(uname, role)
        headers[key] = {"Authorization": f"Bearer {tok}"}
    db_session.commit()
    return headers
