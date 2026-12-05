import os
import tempfile

_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_db.close()
os.environ["DATABASE_URL"] = f"sqlite:///{_db.name}"
os.environ["SENTINEL_SECRET_KEY"] = "sentinel-test-secret"
os.environ["VIRUSTOTAL_ENABLED"] = "0"
os.environ["CORS_ORIGINS"] = "http://localhost:5173"
os.environ["RATE_LIMIT_AUTH"] = "1000"

import atexit

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.db import Base, engine  # noqa: E402
from app.main import app, get_db  # noqa: E402


def cleanup() -> None:
    engine.dispose()
    if os.path.exists(_db.name):
        os.remove(_db.name)


atexit.register(cleanup)
TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def register(test_client: TestClient, email: str, display_name: str = "Analyst") -> dict:
    response = test_client.post("/api/auth/register", json={
        "email": email, "display_name": display_name, "password": "supersecret1",
    })
    assert response.status_code == 200, response.text
    return response.json()


def auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
