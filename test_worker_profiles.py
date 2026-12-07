"""Regression tests for persistent BUILDConnect worker profiles.

Run with: python -m unittest test_worker_profiles.py
Uses an isolated temporary SQLite database; it never touches production data.
"""
import os
import tempfile
import unittest

_DB_FILE = tempfile.NamedTemporaryFile(prefix="buildconnect-worker-tests-", suffix=".sqlite3", delete=False)
_DB_FILE.close()
os.environ["BUILDCONNECT_DB"] = _DB_FILE.name
os.environ.pop("DATABASE_URL", None)
os.environ.pop("RENDER_DATABASE_URL", None)

import app as buildconnect_app


class WorkerProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        buildconnect_app.app.config.update(TESTING=True, SECRET_KEY="test-only-secret")

    def setUp(self):
        self.client = buildconnect_app.app.test_client()
        with buildconnect_app.connect_db() as db:
            db.execute("DELETE FROM worker_profile_links")
            db.execute("DELETE FROM worker_profiles")
            db.execute("DELETE FROM users")
            db.execute(
                """INSERT INTO users(name,email,phone,password_hash,role,status,created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                ("Test Homeowner", "test@example.com", None, "unused", "Homeowner", "approved", buildconnect_app.now()),
            )
            user = db.execute("SELECT id FROM users WHERE email=?", ("test@example.com",)).fetchone()
            self.user_id = user["id"]
        with self.client.session_transaction() as session:
            session["user_id"] = self.user_id

    def tearDown(self):
        self.client = None

    def payload(self):
        return {
            "name": "Test Worker",
            "phone": "9876543210",
            "trade": "Masonry",
            "skills": "Brickwork, Plastering",
            "exp": 4,
            "city": "Pune",
            "wage": 850,
            "teamSize": 3,
            "availability": "Immediate",
            "notifyChannel": "sms",
            "notifyConsent": False,
        }

    def test_profile_persists_and_is_listed(self):
        created = self.client.post("/api/worker-profiles", json=self.payload())
        self.assertEqual(created.status_code, 201, created.get_json())
        profile = created.get_json()["item"]
        self.assertEqual(profile["name"], "Test Worker")
        self.assertEqual(profile["skills"], ["Brickwork", "Plastering"])
        self.assertEqual(profile["phone"], "+919876543210")
        self.assertFalse(profile["notifyConsent"])

        # A separate GET request must read the persisted database record.
        listed = self.client.get("/api/worker-profiles")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(len(listed.get_json()["items"]), 1)
        self.assertEqual(listed.get_json()["items"][0]["id"], profile["id"])

    def test_string_false_does_not_grant_notification_consent(self):
        payload = self.payload()
        payload["notifyConsent"] = "false"
        created = self.client.post("/api/worker-profiles", json=payload)
        self.assertEqual(created.status_code, 201, created.get_json())
        self.assertFalse(created.get_json()["item"]["notifyConsent"])
        with buildconnect_app.connect_db() as db:
            row = db.execute(
                "SELECT notify_consent FROM worker_profiles WHERE id=?",
                (created.get_json()["item"]["id"].removeprefix("profile-"),),
            ).fetchone()
        self.assertEqual(row["notify_consent"], 0)

    def test_worker_can_see_existing_profile_by_account_or_matching_phone(self):
        # A homeowner registers a profile for a worker; the worker signs in later
        # with the same mobile number and should see that profile without re-registering.
        created = self.client.post("/api/worker-profiles", json=self.payload())
        self.assertEqual(created.status_code, 201, created.get_json())
        with buildconnect_app.connect_db() as db:
            db.execute(
                """INSERT INTO users(name,email,phone,password_hash,role,status,created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                ("Test Worker", "worker@example.com", "+919876543210", "unused", "Worker", "approved", buildconnect_app.now()),
            )
            worker_id = db.execute("SELECT id FROM users WHERE email=?", ("worker@example.com",)).fetchone()["id"]
        with self.client.session_transaction() as session:
            session["user_id"] = worker_id

        response = self.client.get("/api/worker/my-profile")
        self.assertEqual(response.status_code, 200, response.get_json())
        item = response.get_json()["item"]
        self.assertEqual(item["name"], "Test Worker")
        self.assertEqual(item["phone"], "+919876543210")
        self.assertEqual(item["id"], created.get_json()["item"]["id"])

    def test_non_worker_cannot_use_my_profile_endpoint(self):
        response = self.client.get("/api/worker/my-profile")
        self.assertEqual(response.status_code, 403)

    def test_invalid_phone_is_rejected_without_saving(self):
        payload = self.payload()
        payload["phone"] = "123"
        response = self.client.post("/api/worker-profiles", json=payload)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/api/worker-profiles").get_json()["items"], [])

    def test_requires_approved_login(self):
        self.client.post("/api/auth/logout")
        response = self.client.post("/api/worker-profiles", json=self.payload())
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
