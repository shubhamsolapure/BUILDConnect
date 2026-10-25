"""Regression tests for BUILDConnect authentication and authorization.

Run with: python -m unittest discover -s tests -v
These tests use an isolated temporary SQLite database and never touch production data.
"""
import os
import tempfile
import unittest
from pathlib import Path

_TEST_DIR = tempfile.TemporaryDirectory(prefix="buildconnect-tests-")
os.environ.pop("RENDER", None)
os.environ.pop("DATABASE_URL", None)
os.environ.pop("RENDER_DATABASE_URL", None)
os.environ["BUILDCONNECT_DB"] = str(Path(_TEST_DIR.name) / "test.sqlite3")
os.environ["SECRET_KEY"] = "test-only-secret-key-not-for-production"

import app as buildconnect
from werkzeug.security import generate_password_hash


class SecurityRegressionTests(unittest.TestCase):
    def setUp(self):
        self.client = buildconnect.app.test_client()
        with buildconnect.connect_db() as db:
            for table in ("auth_attempts", "app_state", "requests", "api_events", "work_offers", "users"):
                db.execute(f"DELETE FROM {table}")
        self.admin_id = self.create_user("admin@example.test", "Admin", "approved")
        self.user_id = self.create_user("user@example.test", "Homeowner", "approved")

    def create_user(self, email, role, status):
        with buildconnect.connect_db() as db:
            cur = db.execute(
                "INSERT INTO users(name,email,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?) RETURNING id",
                ("Test User", email, generate_password_hash("test-password-123"), role, status, buildconnect.now()),
            )
            return cur.fetchone()["id"]

    def login(self, email="user@example.test"):
        return self.client.post(
            "/api/auth/login",
            json={"email": email, "password": "test-password-123"},
        )

    def test_protected_state_requires_login(self):
        response = self.client.get("/api/state")
        self.assertEqual(response.status_code, 401)

    def test_regular_user_cannot_write_shared_state(self):
        self.assertEqual(self.login().status_code, 200)
        response = self.client.put(
            "/api/state",
            json={"projects": [], "workers": [], "surplus": [], "issues": []},
        )
        self.assertEqual(response.status_code, 403)

    def test_regular_user_cannot_access_admin_endpoints(self):
        self.assertEqual(self.login().status_code, 200)
        for path in ("/api/admin/pending-users", "/api/requests", "/api/events", "/api/work-offers"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 403)

    def test_public_registration_cannot_assign_admin_role(self):
        response = self.client.post(
            "/api/auth/register",
            json={
                "name": "Attempted Admin",
                "email": "attempted-admin@example.test",
                "password": "long-enough-password",
                "role": "Admin",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_pending_account_cannot_log_in(self):
        self.create_user("pending@example.test", "Worker", "pending")
        response = self.client.post(
            "/api/auth/login",
            json={"email": "pending@example.test", "password": "test-password-123"},
        )
        self.assertEqual(response.status_code, 403)

    def test_security_headers_are_present(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")


if __name__ == "__main__":
    unittest.main()
