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
            for table in ("professional_reviews", "notifications", "site_issues", "direct_work_offers", "admin_audit_log", "project_assignments", "project_applications", "workspace_records", "organization_members", "organizations", "professional_profiles", "worker_profile_links", "worker_profiles", "auth_attempts", "app_state", "requests", "api_events", "work_offers", "users"):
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
        response = self.client.get('/api/state')
        self.assertEqual(response.status_code, 401)

    def test_unknown_api_endpoint_returns_json_not_html(self):
        response = self.client.get('/api/worker/route-that-does-not-exist')
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.mimetype, 'application/json')
        self.assertIn('API endpoint not found', response.get_json()['error'])

    def test_api_server_error_identifies_endpoint_without_exposing_exception_details(self):
        with buildconnect.app.test_request_context('/api/diagnostic-check'):
            response, status = buildconnect.api_internal_error(RuntimeError('private database detail'))
            payload = response.get_json()
            self.assertEqual(status, 500)
            self.assertIn('/api/diagnostic-check', payload['error'])
            self.assertIn('RuntimeError', payload['error'])
            self.assertNotIn('private database detail', payload['error'])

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

    def test_approved_worker_accounts_and_profiles_appear_in_all_hiring_directories(self):
        worker_id = self.create_user('directory-worker@example.test', 'Worker', 'approved')
        engineer_id = self.create_user('directory-engineer-hiring@example.test', 'Engineer', 'approved')
        contractor_id = self.create_user('directory-contractor-hiring@example.test', 'Contractor', 'approved')

        # A newly approved Worker account is discoverable before profile completion.
        for email in ('user@example.test', 'directory-engineer-hiring@example.test', 'directory-contractor-hiring@example.test'):
            self.client.post('/api/auth/logout')
            self.assertEqual(self.login(email).status_code, 200)
            response = self.client.get('/api/worker-profiles')
            self.assertEqual(response.status_code, 200, response.get_json())
            worker = next((item for item in response.get_json()['items'] if item.get('user_id') == worker_id), None)
            self.assertIsNotNone(worker)
            self.assertFalse(worker['profile_complete'])
            self.assertEqual(worker['id'], 'account-' + str(worker_id))

        # The Worker completes their profile through the same linked account.
        self.client.post('/api/auth/logout')
        self.assertEqual(self.login('directory-worker@example.test').status_code, 200)
        created = self.client.post('/api/worker-profiles', json={
            'name': 'Directory Worker', 'phone': '9876543210', 'trade': 'Masonry',
            'skills': 'Brickwork, Plastering', 'exp': 4, 'city': 'Pune',
            'wage': 850, 'teamSize': 1, 'availability': 'Immediate',
            'notifyChannel': 'sms', 'notifyConsent': False
        })
        self.assertEqual(created.status_code, 201, created.get_json())
        own_profile = self.client.get('/api/worker/my-profile')
        self.assertEqual(own_profile.status_code, 200)
        self.assertEqual(own_profile.get_json()['item']['trade'], 'Masonry')

        # Homeowner, Engineer and Contractor now see the complete profile with the hireable account ID.
        for email in ('user@example.test', 'directory-engineer-hiring@example.test', 'directory-contractor-hiring@example.test'):
            self.client.post('/api/auth/logout')
            self.assertEqual(self.login(email).status_code, 200)
            response = self.client.get('/api/worker-profiles')
            worker = next((item for item in response.get_json()['items'] if item.get('user_id') == worker_id), None)
            self.assertIsNotNone(worker)
            self.assertTrue(worker['profile_complete'])
            self.assertEqual(worker['trade'], 'Masonry')
            self.assertEqual(worker['city'], 'Pune')

    def test_engineer_and_supplier_registration_populate_professional_directory(self):
        registrations = [
            ("directory-engineer@example.test", "Engineer", "Pune", "Structural design"),
            ("directory-supplier@example.test", "Supplier", "Mumbai", "Cement and steel"),
        ]
        account_ids = {}
        for email, role, city, specialty in registrations:
            response = self.client.post(
                "/api/auth/register",
                json={
                    "name": role + " Directory Test",
                    "email": email,
                    "registration_method": "email",
                    "password": "long-enough-password",
                    "role": role,
                    "professional_city": city,
                    "professional_specialty": specialty,
                },
            )
            self.assertEqual(response.status_code, 202, response.get_json())
            with buildconnect.connect_db() as db:
                user = db.execute("SELECT id,status FROM users WHERE email=?", (email,)).fetchone()
                profile = db.execute(
                    "SELECT category,city,specialty FROM professional_profiles WHERE user_id=?",
                    (user["id"],),
                ).fetchone()
            self.assertEqual(user["status"], "pending")
            self.assertIsNotNone(profile)
            self.assertEqual(profile["category"], "Civil Engineer" if role == "Engineer" else "Material Supplier")
            self.assertEqual(profile["city"], city)
            self.assertEqual(profile["specialty"], specialty)
            account_ids[email] = user["id"]

        # Pending professional accounts must not appear in the directory.
        self.assertEqual(self.login("admin@example.test").status_code, 200)
        pending_directory = self.client.get("/api/professional-profiles")
        self.assertEqual(pending_directory.status_code, 200)
        self.assertEqual(pending_directory.get_json()["items"], [])

        for user_id in account_ids.values():
            approval = self.client.post(f"/api/admin/users/{user_id}/approve")
            self.assertEqual(approval.status_code, 200, approval.get_json())

        self.client.post("/api/auth/logout")
        professional_login = self.client.post(
            "/api/auth/login",
            json={"email": "directory-engineer@example.test", "password": "long-enough-password"},
        )
        self.assertEqual(professional_login.status_code, 200, professional_login.get_json())
        directory = self.client.get("/api/professional-profiles")
        self.assertEqual(directory.status_code, 200, directory.get_json())
        items = directory.get_json()["items"]
        self.assertEqual({item["category"] for item in items}, {"Civil Engineer", "Material Supplier"})
        self.assertEqual({item["city"] for item in items}, {"Pune", "Mumbai"})
        for item in items:
            self.assertNotIn("email", item)
            self.assertNotIn("phone", item)

    def test_existing_engineer_and_supplier_accounts_are_backfilled(self):
        engineer_id = self.create_user("existing-engineer@example.test", "Engineer", "approved")
        supplier_id = self.create_user("existing-supplier@example.test", "Supplier", "approved")
        buildconnect.init_db()
        with buildconnect.connect_db() as db:
            rows = db.execute(
                "SELECT user_id,category FROM professional_profiles WHERE user_id IN (?,?)",
                (engineer_id, supplier_id),
            ).fetchall()
        categories = {row["user_id"]: row["category"] for row in rows}
        self.assertEqual(categories, {
            engineer_id: "Civil Engineer",
            supplier_id: "Material Supplier",
        })

    def test_homeowner_registration_does_not_create_professional_profile(self):
        response = self.client.post(
            "/api/auth/register",
            json={
                "name": "New Homeowner",
                "email": "new-homeowner@example.test",
                "registration_method": "email",
                "password": "long-enough-password",
                "role": "Homeowner",
            },
        )
        self.assertEqual(response.status_code, 202)
        with buildconnect.connect_db() as db:
            user_id = db.execute(
                "SELECT id FROM users WHERE email=?", ("new-homeowner@example.test",)
            ).fetchone()["id"]
            profile = db.execute(
                "SELECT id FROM professional_profiles WHERE user_id=?", (user_id,)
            ).fetchone()
        self.assertIsNone(profile)

    def test_engineer_registration_requires_directory_city(self):
        response = self.client.post(
            "/api/auth/register",
            json={
                "name": "No City Engineer",
                "email": "no-city-engineer@example.test",
                "registration_method": "email",
                "password": "long-enough-password",
                "role": "Engineer",
            },
        )
        self.assertEqual(response.status_code, 400)
        with buildconnect.connect_db() as db:
            row = db.execute(
                "SELECT id FROM users WHERE email=?", ("no-city-engineer@example.test",)
            ).fetchone()
        self.assertIsNone(row)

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

    def test_admin_can_approve_pending_account_and_then_it_can_log_in(self):
        pending_id = self.create_user("pending-engineer@example.test", "Engineer", "pending")

        blocked = self.client.post(
            "/api/auth/login",
            json={"email": "pending-engineer@example.test", "password": "test-password-123"},
        )
        self.assertEqual(blocked.status_code, 403)

        self.assertEqual(self.login("admin@example.test").status_code, 200)
        approved = self.client.post(f"/api/admin/users/{pending_id}/approve")
        self.assertEqual(approved.status_code, 200, approved.get_json())

        self.client.post("/api/auth/logout")
        allowed = self.client.post(
            "/api/auth/login",
            json={"email": "pending-engineer@example.test", "password": "test-password-123"},
        )
        self.assertEqual(allowed.status_code, 200, allowed.get_json())
        self.assertEqual(allowed.get_json()["user"]["role"], "Engineer")

    def test_non_admin_cannot_approve_pending_account(self):
        pending_id = self.create_user("awaiting@example.test", "Worker", "pending")
        self.assertEqual(self.login().status_code, 200)

        response = self.client.post(f"/api/admin/users/{pending_id}/approve")
        self.assertEqual(response.status_code, 403)
        with buildconnect.connect_db() as db:
            row = db.execute("SELECT status FROM users WHERE id=?", (pending_id,)).fetchone()
        self.assertEqual(row["status"], "pending")

    def test_admin_bootstrap_refuses_local_sqlite_database(self):
        self.assertFalse(buildconnect.USE_POSTGRES)
        with self.assertRaisesRegex(SystemExit, "requires DATABASE_URL"):
            buildconnect.create_first_admin()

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


    def create_organization(self, name="Test Workspace"):
        response = self.client.post("/api/organizations", json={"name": name})
        self.assertEqual(response.status_code, 201, response.get_json())
        return response.get_json()["organization"]["id"]

    def test_user_can_create_org_and_is_owner(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        response = self.client.get(f"/api/organizations/{organization_id}/members")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["items"][0]["role"], "org_owner")

    def test_non_member_cannot_read_organization_records(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.assertEqual(self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Private project", "payload": {}},
        ).status_code, 201)
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("outsider@example.test").status_code, 401)  # unknown account
        # Create and authenticate a second approved user.
        self.create_user("outsider@example.test", "Homeowner", "approved")
        self.assertEqual(self.login("outsider@example.test").status_code, 200)
        response = self.client.get(f"/api/organizations/{organization_id}/records")
        self.assertEqual(response.status_code, 403)


    def test_member_cannot_create_or_update_workspace_records(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        created = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Protected", "payload": {}},
        )
        self.assertEqual(created.status_code, 201)
        record_id = created.get_json()["id"]
        self.create_user("ordinary-member@example.test", "Worker", "approved")
        with buildconnect.connect_db() as db:
            member_id = db.execute("SELECT id FROM users WHERE email=?", ("ordinary-member@example.test",)).fetchone()["id"]
            db.execute("""INSERT INTO organization_members(organization_id,user_id,role,status,created_at)
                          VALUES(?,?,?,?,?)""",
                       (organization_id, member_id, "member", "active", buildconnect.now()))
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("ordinary-member@example.test").status_code, 200)
        self.assertEqual(self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Unauthorized", "payload": {}},
        ).status_code, 403)
        self.assertEqual(self.client.put(
            f"/api/organizations/{organization_id}/records/{record_id}",
            json={"title": "Tampered", "payload": {}},
        ).status_code, 403)

    def test_editor_can_create_and_update_but_cannot_delete_or_manage_members(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.create_user("editor@example.test", "Homeowner", "approved")
        with buildconnect.connect_db() as db:
            editor_id = db.execute("SELECT id FROM users WHERE email=?", ("editor@example.test",)).fetchone()["id"]
            db.execute("""INSERT INTO organization_members(organization_id,user_id,role,status,created_at)
                          VALUES(?,?,?,?,?)""",
                       (organization_id, editor_id, "editor", "active", buildconnect.now()))
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("editor@example.test").status_code, 200)
        created = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Editor project", "payload": {}},
        )
        self.assertEqual(created.status_code, 201, created.get_json())
        record_id = created.get_json()["id"]
        self.assertEqual(self.client.put(
            f"/api/organizations/{organization_id}/records/{record_id}",
            json={"title": "Edited by editor", "payload": {"status": "Planning"}},
        ).status_code, 200)
        self.assertEqual(self.client.delete(
            f"/api/organizations/{organization_id}/records/{record_id}"
        ).status_code, 403)
        self.assertEqual(self.client.post(
            f"/api/organizations/{organization_id}/members",
            json={"email": "user@example.test", "role": "viewer"},
        ).status_code, 403)

    def test_viewer_cannot_create_workspace_records(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.create_user("viewer@example.test", "Worker", "approved")
        with buildconnect.connect_db() as db:
            viewer_id = db.execute("SELECT id FROM users WHERE email=?", ("viewer@example.test",)).fetchone()["id"]
            db.execute("""INSERT INTO organization_members(organization_id,user_id,role,status,created_at)
                          VALUES(?,?,?,?,?)""",
                       (organization_id, viewer_id, "viewer", "active", buildconnect.now()))
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("viewer@example.test").status_code, 200)
        response = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Not allowed", "payload": {}},
        )
        self.assertEqual(response.status_code, 403)

    def test_owner_can_add_approved_member_but_cannot_grant_owner(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.create_user("member@example.test", "Worker", "approved")
        response = self.client.post(
            f"/api/organizations/{organization_id}/members",
            json={"email": "member@example.test", "role": "member"},
        )
        self.assertEqual(response.status_code, 200)
        response = self.client.post(
            f"/api/organizations/{organization_id}/members",
            json={"email": "member@example.test", "role": "org_owner"},
        )
        self.assertEqual(response.status_code, 400)


    def test_owner_can_update_and_delete_workspace_record(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        created = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Before", "payload": {"location": "Pune"}},
        )
        record_id = created.get_json()["id"]
        updated = self.client.put(
            f"/api/organizations/{organization_id}/records/{record_id}",
            json={"title": "After", "payload": {"location": "Mumbai", "status": "Active"}},
        )
        self.assertEqual(updated.status_code, 200, updated.get_json())
        self.assertEqual(updated.get_json()["item"]["title"], "After")
        self.assertEqual(updated.get_json()["item"]["payload"]["location"], "Mumbai")
        deleted = self.client.delete(f"/api/organizations/{organization_id}/records/{record_id}")
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(self.client.get(f"/api/organizations/{organization_id}/records").get_json()["items"], [])

    def test_viewer_cannot_update_or_delete_workspace_records(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        created = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Protected", "payload": {}},
        )
        record_id = created.get_json()["id"]
        self.create_user("viewer2@example.test", "Worker", "approved")
        with buildconnect.connect_db() as db:
            viewer_id = db.execute("SELECT id FROM users WHERE email=?", ("viewer2@example.test",)).fetchone()["id"]
            db.execute("""INSERT INTO organization_members(organization_id,user_id,role,status,created_at)
                          VALUES(?,?,?,?,?)""",
                       (organization_id, viewer_id, "viewer", "active", buildconnect.now()))
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("viewer2@example.test").status_code, 200)
        self.assertEqual(self.client.put(
            f"/api/organizations/{organization_id}/records/{record_id}",
            json={"title": "Tampered", "payload": {}},
        ).status_code, 403)
        self.assertEqual(self.client.delete(
            f"/api/organizations/{organization_id}/records/{record_id}"
        ).status_code, 403)

    def test_member_removal_preserves_workspace_records(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.create_user("remove-me@example.test", "Worker", "approved")
        self.assertEqual(self.client.post(
            f"/api/organizations/{organization_id}/members",
            json={"email": "remove-me@example.test", "role": "member"},
        ).status_code, 200)
        with buildconnect.connect_db() as db:
            target_id = db.execute("SELECT id FROM users WHERE email=?", ("remove-me@example.test",)).fetchone()["id"]
        removed = self.client.delete(f"/api/organizations/{organization_id}/members/{target_id}")
        self.assertEqual(removed.status_code, 200, removed.get_json())
        rows = self.client.get(f"/api/organizations/{organization_id}/members").get_json()["items"]
        self.assertNotIn(target_id, [item["id"] for item in rows if item["status"] == "active"])

    def test_record_payload_size_is_bounded_on_update(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        created = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Bounded", "payload": {}},
        )
        record_id = created.get_json()["id"]
        response = self.client.put(
            f"/api/organizations/{organization_id}/records/{record_id}",
            json={"title": "Too large", "payload": {"text": "x" * 100_001}},
        )
        self.assertEqual(response.status_code, 400)


    def test_owner_cannot_be_demoted_by_member_upsert(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        response = self.client.post(
            f"/api/organizations/{organization_id}/members",
            json={"email": "user@example.test", "role": "viewer"},
        )
        self.assertEqual(response.status_code, 400)
        members = self.client.get(f"/api/organizations/{organization_id}/members").get_json()["items"]
        owner = next(item for item in members if item["email"] == "user@example.test")
        self.assertEqual(owner["role"], "org_owner")

    def test_organization_names_are_validated(self):
        self.assertEqual(self.login().status_code, 200)
        response = self.client.post("/api/organizations", json={"name": " "})
        self.assertEqual(response.status_code, 400)



    def test_global_admin_has_no_implicit_workspace_access(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization("Private workspace")
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("admin@example.test").status_code, 200)
        organizations = self.client.get("/api/organizations").get_json()["items"]
        self.assertNotIn(organization_id, [item["id"] for item in organizations])
        self.assertEqual(self.client.get(f"/api/organizations/{organization_id}/members").status_code, 403)
        self.assertEqual(self.client.get(f"/api/organizations/{organization_id}/records").status_code, 403)

    def test_workspace_admin_cannot_remove_another_workspace_admin(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.create_user("admin-one@example.test", "Worker", "approved")
        self.create_user("admin-two@example.test", "Homeowner", "approved")
        for email in ("admin-one@example.test", "admin-two@example.test"):
            self.assertEqual(self.client.post(
                f"/api/organizations/{organization_id}/members",
                json={"email": email, "role": "org_admin"},
            ).status_code, 200)
        with buildconnect.connect_db() as db:
            target_id = db.execute("SELECT id FROM users WHERE email=?", ("admin-two@example.test",)).fetchone()["id"]
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("admin-one@example.test").status_code, 200)
        response = self.client.delete(f"/api/organizations/{organization_id}/members/{target_id}")
        self.assertEqual(response.status_code, 403, response.get_json())


    def test_worker_cannot_use_organization_workspace_even_if_added_as_editor(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.create_user("worker-portal@example.test", "Worker", "approved")
        with buildconnect.connect_db() as db:
            worker_id = db.execute("SELECT id FROM users WHERE email=?", ("worker-portal@example.test",)).fetchone()["id"]
            db.execute("""INSERT INTO organization_members(organization_id,user_id,role,status,created_at)
                          VALUES(?,?,?,?,?)""",
                       (organization_id, worker_id, "editor", "active", buildconnect.now()))
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("worker-portal@example.test").status_code, 200)
        self.assertEqual(self.client.get("/api/organizations").status_code, 403)
        self.assertEqual(self.client.get(f"/api/organizations/{organization_id}/records").status_code, 403)
        self.assertEqual(self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Should be blocked", "payload": {}},
        ).status_code, 403)
        self.assertEqual(self.client.get("/api/worker/projects").status_code, 200)
        self.assertEqual(self.client.get("/api/worker/applications").status_code, 200)

    def test_workspace_owner_can_update_worker_application_status(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        created = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Hiring project",
                  "payload": {"open_for_workers": True, "status": "Planning"}},
        )
        self.assertEqual(created.status_code, 201, created.get_json())
        record_id = created.get_json()["id"]
        worker_id = self.create_user("applicant@example.test", "Worker", "approved")
        with buildconnect.connect_db() as db:
            db.execute("""INSERT INTO project_applications
                          (organization_id,record_id,worker_id,message,status,created_at)
                          VALUES(?,?,?,?,?,?)""",
                       (organization_id, record_id, worker_id, "Available next week", "pending", buildconnect.now()))
            application_id = db.execute(
                "SELECT id FROM project_applications WHERE record_id=? AND worker_id=?", (record_id, worker_id)
            ).fetchone()["id"]
        response = self.client.put(
            f"/api/organizations/{organization_id}/applications/{application_id}",
            json={"status": "accepted"},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["item"]["status"], "accepted")
        self.assertEqual(self.client.put(
            f"/api/organizations/{organization_id}/applications/{application_id}",
            json={"status": "not-a-status"},
        ).status_code, 400)


    def test_editor_can_create_organization_procurement_request_and_it_persists(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        response = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "procurement", "title": "OPC cement",
                  "payload": {"quantity": 100, "unit": "bags", "status": "Request drafted"}},
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        listed = self.client.get(f"/api/organizations/{organization_id}/records")
        self.assertEqual(listed.status_code, 200)
        item = next(row for row in listed.get_json()["items"] if row["record_type"] == "procurement")
        self.assertEqual(item["title"], "OPC cement")
        self.assertEqual(item["payload"]["quantity"], 100)

    def test_project_operations_records_persist_and_are_organization_scoped(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        operations = [
            ("task", "Pour foundation", {"status": "In Progress", "due_date": "2026-12-20", "priority": "High"}),
            ("milestone", "Foundation complete", {"status": "Pending", "due_date": "2026-12-24"}),
            ("site_log", "Daily site report", {"report_date": "2026-12-13", "work_completed": "Excavation completed"}),
            ("expense", "Cement delivery", {"amount": 12500.0, "category": "Materials", "expense_date": "2026-12-13"}),
        ]
        for record_type, title, payload in operations:
            with self.subTest(record_type=record_type):
                response = self.client.post(
                    f"/api/organizations/{organization_id}/records",
                    json={"record_type": record_type, "title": title, "payload": payload},
                )
                self.assertEqual(response.status_code, 201, response.get_json())
        listed = self.client.get(f"/api/organizations/{organization_id}/records")
        self.assertEqual(listed.status_code, 200)
        items = listed.get_json()["items"]
        for record_type, title, payload in operations:
            item = next(row for row in items if row["record_type"] == record_type)
            self.assertEqual(item["title"], title)
            for key, value in payload.items():
                self.assertEqual(item["payload"][key], value)

    def test_project_budget_and_linked_expenses_are_scoped_to_workspace(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization("Budget workspace")
        project = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Kitchen renovation",
                  "payload": {"budget_estimate": 250000}},
        )
        self.assertEqual(project.status_code, 201, project.get_json())
        project_id = project.get_json()["id"]
        expense = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "expense", "title": "Cement",
                  "payload": {"amount": 12000, "expense_date": "2026-12-13",
                              "category": "Materials", "project_record_id": project_id}},
        )
        self.assertEqual(expense.status_code, 201, expense.get_json())
        other_workspace_id = self.create_organization("Separate workspace")
        cross_link = self.client.post(
            f"/api/organizations/{other_workspace_id}/records",
            json={"record_type": "expense", "title": "Cross-linked expense",
                  "payload": {"amount": 100, "expense_date": "2026-12-13",
                              "project_record_id": project_id}},
        )
        self.assertEqual(cross_link.status_code, 400)
        listed = self.client.get(f"/api/organizations/{organization_id}/records").get_json()["items"]
        saved_project = next(item for item in listed if item["record_type"] == "project")
        saved_expense = next(item for item in listed if item["record_type"] == "expense")
        self.assertEqual(saved_project["payload"]["budget_estimate"], 250000)
        self.assertEqual(saved_expense["payload"]["project_record_id"], project_id)

    def test_project_operation_payload_validation_rejects_invalid_values(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        invalid_records = [
            {"record_type": "expense", "title": "Negative cost", "payload": {"amount": -1, "expense_date": "2026-12-13"}},
            {"record_type": "expense", "title": "Bad date", "payload": {"amount": 100, "expense_date": "2026-02-31"}},
            {"record_type": "task", "title": "Bad priority", "payload": {"priority": "Impossible", "progress": 0}},
            {"record_type": "site_log", "title": "Empty report", "payload": {"report_date": "2026-12-13", "work_completed": "   "}},
        ]
        for record in invalid_records:
            with self.subTest(record=record["title"]):
                response = self.client.post(
                    f"/api/organizations/{organization_id}/records", json=record
                )
                self.assertEqual(response.status_code, 400, response.get_json())

    def test_project_task_status_can_be_updated_and_persists(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        created = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "task", "title": "Pour concrete",
                  "payload": {"status": "Not started", "priority": "High", "progress": 0}},
        )
        self.assertEqual(created.status_code, 201, created.get_json())
        record_id = created.get_json()["id"]
        updated = self.client.put(
            f"/api/organizations/{organization_id}/records/{record_id}",
            json={"title": "Pour concrete",
                  "payload": {"status": "Completed", "priority": "High", "progress": 100}},
        )
        self.assertEqual(updated.status_code, 200, updated.get_json())
        listed = self.client.get(f"/api/organizations/{organization_id}/records")
        record = next(item for item in listed.get_json()["items"] if item["id"] == record_id)
        self.assertEqual(record["payload"]["status"], "Completed")
        self.assertEqual(record["payload"]["progress"], 100)

    def test_worker_cannot_create_project_operations_records(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.create_user("operations-worker@example.test", "Worker", "approved")
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("operations-worker@example.test").status_code, 200)
        for record_type in ("task", "milestone", "site_log", "expense"):
            with self.subTest(record_type=record_type):
                response = self.client.post(
                    f"/api/organizations/{organization_id}/records",
                    json={"record_type": record_type, "title": "Should be blocked", "payload": {}},
                )
                self.assertEqual(response.status_code, 403)

    def test_worker_cannot_create_procurement_request(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        self.create_user("procurement-worker@example.test", "Worker", "approved")
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("procurement-worker@example.test").status_code, 200)
        response = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "procurement", "title": "Cement",
                  "payload": {"quantity": 10, "unit": "bags"}},
        )
        self.assertEqual(response.status_code, 403)

    def test_admin_cannot_create_records_for_nonexistent_organization(self):
        self.assertEqual(self.login("admin@example.test").status_code, 200)
        response = self.client.post(
            "/api/organizations/999999/records",
            json={"record_type": "project", "title": "Orphan record", "payload": {}},
        )
        self.assertEqual(response.status_code, 403)



    def test_professional_can_edit_own_directory_profile(self):
        engineer_id = self.create_user("profile-owner@example.test", "Engineer", "approved")
        buildconnect.init_db()
        self.client.post("/api/auth/logout")
        response = self.login("profile-owner@example.test")
        self.assertEqual(response.status_code, 200)
        updated = self.client.put(
            "/api/professional-profiles/me",
            json={"city": "Pune", "specialty": "Structural design", "experience": 7,
                  "rate": "Contact for rates", "bio": "RCC design and site supervision."},
        )
        self.assertEqual(updated.status_code, 200, updated.get_json())
        directory = self.client.get("/api/professional-profiles?q=structural&city=pune")
        self.assertEqual(directory.status_code, 200)
        item = next(row for row in directory.get_json()["items"] if row["user_id"] == engineer_id)
        self.assertEqual(item["specialty"], "Structural design")
        self.assertEqual(item["exp"], 7)

    def test_notifications_are_user_scoped_and_mark_read(self):
        with buildconnect.connect_db() as db:
            buildconnect.create_user_notification(db, self.user_id, "Test notification", "Private message", "test", "/")
            buildconnect.create_user_notification(db, self.admin_id, "Admin only", "Not for user", "test", "/")
        self.assertEqual(self.login().status_code, 200)
        response = self.client.get("/api/notifications")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["unread_count"], 1)
        item = response.get_json()["items"][0]
        self.assertEqual(item["title"], "Test notification")
        self.assertEqual(self.client.patch(f"/api/notifications/{item['id']}/read").status_code, 200)
        self.assertEqual(self.client.get("/api/notifications").get_json()["unread_count"], 0)

    def test_admin_can_verify_approved_professional(self):
        engineer_id = self.create_user("verify-me@example.test", "Engineer", "approved")
        buildconnect.init_db()
        self.assertEqual(self.login("admin@example.test").status_code, 200)
        response = self.client.post(f"/api/admin/users/{engineer_id}/verify")
        self.assertEqual(response.status_code, 200, response.get_json())
        directory = self.client.get("/api/professional-profiles")
        item = next(row for row in directory.get_json()["items"] if row["user_id"] == engineer_id)
        self.assertTrue(item["verified"])

    def test_professional_review_requires_completed_assigned_project_and_admin_moderation(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        engineer_id = self.create_user("reviewed-engineer@example.test", "Engineer", "approved")
        buildconnect.init_db()
        created = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Completed design project",
                  "payload": {"status": "Completed", "professional_user_ids": [engineer_id]}},
        )
        self.assertEqual(created.status_code, 201, created.get_json())
        review = self.client.post(
            f"/api/professional-profiles/{engineer_id}/reviews",
            json={"project_id": created.get_json()["id"], "rating": 5, "comment": "Good project support."},
        )
        self.assertEqual(review.status_code, 201, review.get_json())
        self.assertEqual(self.client.get(f"/api/professional-profiles/{engineer_id}/reviews").get_json()["items"], [])
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("admin@example.test").status_code, 200)
        with buildconnect.connect_db() as db:
            review_id = db.execute("SELECT id FROM professional_reviews WHERE professional_user_id=?", (engineer_id,)).fetchone()["id"]
        approved = self.client.post(f"/api/admin/reviews/{review_id}/approve")
        self.assertEqual(approved.status_code, 200, approved.get_json())
        visible = self.client.get(f"/api/professional-profiles/{engineer_id}/reviews")
        self.assertEqual(len(visible.get_json()["items"]), 1)

    def test_project_owner_can_invite_worker_and_worker_can_accept(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization("Assignment Workspace")
        project = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "House masonry", "payload": {"location": "Pune"}},
        )
        self.assertEqual(project.status_code, 201, project.get_json())
        worker_id = self.create_user("assigned-worker@example.test", "Worker", "approved")
        invited = self.client.post(
            f"/api/organizations/{organization_id}/projects/{project.get_json()['id']}/assign",
            json={"assignee_user_id": worker_id, "message": "Please review the masonry work."},
        )
        self.assertEqual(invited.status_code, 201, invited.get_json())
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("assigned-worker@example.test").status_code, 200)
        self.assertEqual(self.client.get("/api/notifications").get_json()["unread_count"], 1)
        assignments = self.client.get("/api/my/assignments")
        self.assertEqual(assignments.status_code, 200, assignments.get_json())
        assignment = assignments.get_json()["items"][0]
        self.assertEqual(assignment["status"], "pending")
        self.assertEqual(assignment["project_title"], "House masonry")
        accepted = self.client.patch(
            f"/api/my/assignments/{assignment['id']}", json={"status": "accepted"}
        )
        self.assertEqual(accepted.status_code, 200, accepted.get_json())
        self.assertEqual(self.client.patch(
            f"/api/my/assignments/{assignment['id']}", json={"status": "declined"}
        ).status_code, 409)

        self.client.post("/api/auth/logout")
        self.assertEqual(self.login().status_code, 200)
        workspace_assignments = self.client.get(f"/api/organizations/{organization_id}/assignments")
        self.assertEqual(workspace_assignments.status_code, 200)
        self.assertEqual(workspace_assignments.get_json()["items"][0]["status"], "accepted")
        self.assertEqual(self.client.get("/api/notifications").get_json()["unread_count"], 1)

    def test_project_assignment_rejects_unapproved_and_wrong_role_accounts(self):
        self.assertEqual(self.login().status_code, 200)
        organization_id = self.create_organization()
        project = self.client.post(
            f"/api/organizations/{organization_id}/records",
            json={"record_type": "project", "title": "Test project", "payload": {}},
        )
        pending_worker = self.create_user("pending-assignment@example.test", "Worker", "pending")
        rejected = self.client.post(
            f"/api/organizations/{organization_id}/projects/{project.get_json()['id']}/assign",
            json={"assignee_user_id": pending_worker},
        )
        self.assertEqual(rejected.status_code, 404)
        homeowner = self.create_user("other-homeowner@example.test", "Homeowner", "approved")
        rejected_role = self.client.post(
            f"/api/organizations/{organization_id}/projects/{project.get_json()['id']}/assign",
            json={"assignee_user_id": homeowner},
        )
        self.assertEqual(rejected_role.status_code, 404)


    def test_work_offer_is_saved_as_in_app_notification_without_twilio(self):
        worker_id = self.create_user("in-app-worker@example.test", "Worker", "approved")
        self.assertEqual(self.login().status_code, 200)
        response = self.client.post("/api/work-offers", json={
            "workerId": f"account-{worker_id}",
            "offer": {"jobTitle": "Masonry work", "city": "Pune", "wage": "850"},
        })
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(response.get_json()["status"], "created")
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("in-app-worker@example.test").status_code, 200)
        notifications = self.client.get("/api/notifications")
        self.assertEqual(notifications.status_code, 200)
        offer = notifications.get_json()["items"][0]
        self.assertEqual(offer["kind"], "work_offer")
        self.assertEqual(offer["link"], f"/worker/offers/{response.get_json()['offer_id']}")
        self.assertIn("Masonry work", offer["body"])
        self.assertIn("Pune", offer["body"])

    def test_worker_can_accept_or_decline_direct_offer_and_sender_is_notified(self):
        worker_id = self.create_user("offer-worker@example.test", "Worker", "approved")
        with buildconnect.connect_db() as db:
            db.execute("UPDATE users SET phone=? WHERE id=?", ("9876543210", worker_id))
        self.assertEqual(self.login().status_code, 200)
        created = self.client.post("/api/work-offers", json={
            "workerId": f"account-{worker_id}",
            "offer": {"jobTitle": "Site painting", "city": "Pune", "wage": "900"},
        })
        self.assertEqual(created.status_code, 201, created.get_json())
        offer_id = created.get_json()["offer_id"]

        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("offer-worker@example.test").status_code, 200)
        offers = self.client.get("/api/my/work-offers")
        self.assertEqual(offers.status_code, 200, offers.get_json())
        offer = next(item for item in offers.get_json()["items"] if item["id"] == offer_id)
        self.assertEqual(offer["sender_name"], "Test User")
        self.assertEqual(offer["status"], "pending")
        accepted = self.client.patch(f"/api/my/work-offers/{offer_id}", json={"status": "accepted"})
        self.assertEqual(accepted.status_code, 200, accepted.get_json())
        self.assertEqual(accepted.get_json()["status"], "accepted")
        self.assertEqual(self.client.patch(
            f"/api/my/work-offers/{offer_id}", json={"status": "declined"}
        ).status_code, 409)

        self.client.post("/api/auth/logout")
        self.assertEqual(self.login().status_code, 200)
        sent = self.client.get("/api/my/sent-work-offers")
        self.assertEqual(sent.status_code, 200, sent.get_json())
        sent_offer = next(item for item in sent.get_json()["items"] if item["id"] == offer_id)
        self.assertEqual(sent_offer["status"], "accepted")
        self.assertEqual(sent_offer["worker_name"], "Test User")
        self.assertIsNotNone(sent_offer.get("worker_phone"))
        notifications = self.client.get("/api/notifications")
        self.assertEqual(notifications.status_code, 200)
        response_notification = next(
            item for item in notifications.get_json()["items"]
            if item["kind"] == "work_offer_response" and "accepted" in item["body"]
        )
        self.assertEqual(response_notification["link"], "/offers")

    def test_homeowner_engineer_contractor_and_supplier_can_send_and_track_offers(self):
        worker_id = self.create_user("multi-role-worker@example.test", "Worker", "approved")
        senders = [
            ("user@example.test", "Homeowner"),
            ("offers-engineer@example.test", "Engineer"),
            ("offers-contractor@example.test", "Contractor"),
            ("offers-supplier@example.test", "supplier"),
        ]
        offer_ids = []
        for index, (email, role) in enumerate(senders, start=1):
            if email != "user@example.test":
                self.create_user(email, role, "approved")
            self.client.post("/api/auth/logout")
            self.assertEqual(self.login(email).status_code, 200)
            created = self.client.post("/api/work-offers", json={
                "workerId": f"account-{worker_id}",
                "offer": {"jobTitle": f"Trade work {index}", "city": "Pune", "wage": str(800 + index * 50)},
            })
            self.assertEqual(created.status_code, 201, f"{role}: {created.get_json()}")
            offer_ids.append(created.get_json()["offer_id"])
            sent = self.client.get("/api/my/sent-work-offers")
            self.assertEqual(sent.status_code, 200, f"{role}: {sent.get_json()}")
            self.assertTrue(any(item["id"] == offer_ids[-1] for item in sent.get_json()["items"]))

        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("multi-role-worker@example.test").status_code, 200)
        received = self.client.get("/api/my/work-offers")
        self.assertEqual(received.status_code, 200)
        self.assertEqual({item["id"] for item in received.get_json()["items"]}, set(offer_ids))
        notifications = self.client.get("/api/notifications")
        self.assertEqual(notifications.status_code, 200)
        offer_notifications = [item for item in notifications.get_json()["items"] if item["kind"] == "work_offer"]
        self.assertEqual(len(offer_notifications), 4)
        self.assertTrue(all(item["link"].startswith("/worker/offers/") for item in offer_notifications))

        forbidden = self.client.post("/api/work-offers", json={
            "workerId": f"account-{worker_id}",
            "offer": {"jobTitle": "Worker-to-worker", "city": "Pune", "wage": "800"},
        })
        self.assertEqual(forbidden.status_code, 403)

    def test_site_issue_reports_are_private_and_admin_status_updates_notify_reporter(self):
        self.assertEqual(self.login().status_code, 200)
        created = self.client.post("/api/my/site-issues", json={
            "title": "Water seepage near bathroom duct",
            "description": "Damp patch observed near the second-floor duct.",
            "category": "Water seepage",
            "site_location": "Pune site",
            "priority": "High",
        })
        self.assertEqual(created.status_code, 201, created.get_json())
        issue_id = created.get_json()["item"]["id"]
        own_list = self.client.get("/api/my/site-issues")
        self.assertEqual(own_list.status_code, 200)
        self.assertEqual([item["id"] for item in own_list.get_json()["items"]], [issue_id])

        other_homeowner = self.create_user("other-site-owner@example.test", "Homeowner", "approved")
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("other-site-owner@example.test").status_code, 200)
        other_list = self.client.get("/api/my/site-issues")
        self.assertEqual(other_list.status_code, 200)
        self.assertEqual(other_list.get_json()["items"], [])

        self.client.post("/api/auth/logout")
        self.assertEqual(self.login("admin@example.test").status_code, 200)
        admin_list = self.client.get("/api/admin/site-issues")
        self.assertEqual(admin_list.status_code, 200, admin_list.get_json())
        self.assertTrue(any(item["id"] == issue_id and item["reporter_name"] == "Test User"
                            for item in admin_list.get_json()["items"]))
        updated = self.client.patch(f"/api/admin/site-issues/{issue_id}", json={"status": "reviewing"})
        self.assertEqual(updated.status_code, 200, updated.get_json())

        self.client.post("/api/auth/logout")
        self.assertEqual(self.login().status_code, 200)
        own_list = self.client.get("/api/my/site-issues")
        self.assertEqual(own_list.get_json()["items"][0]["status"], "reviewing")
        notifications = self.client.get("/api/notifications")
        self.assertTrue(any(item["kind"] == "site_issue_update" and "reviewing" in item["body"]
                            for item in notifications.get_json()["items"]))

    def test_worker_cannot_submit_site_issue_reports(self):
        self.create_user("site-worker@example.test", "Worker", "approved")
        self.assertEqual(self.login("site-worker@example.test").status_code, 200)
        self.assertEqual(self.client.get("/api/my/site-issues").status_code, 403)
        self.assertEqual(self.client.post("/api/my/site-issues", json={"title": "Blocked"}).status_code, 403)

    def test_worker_my_profile_uses_phone_fallback_for_legacy_unlinked_profile(self):
        worker_id = self.create_user("legacy-profile-worker@example.test", "Worker", "approved")
        with buildconnect.connect_db() as db:
            db.execute("UPDATE users SET phone=? WHERE id=?", ("9876543210", worker_id))
            db.execute(
                """INSERT INTO worker_profiles
                   (created_by,name,phone,trade,skills,exp,city,wage,team_size,availability,
                    notify_channel,notify_consent,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (worker_id, "Legacy Worker", "+919876543210", "Masonry", '["Brickwork"]', 5,
                 "Pune", 900, 1, "Immediate", "sms", 0, buildconnect.now()),
            )
        self.assertEqual(self.login("legacy-profile-worker@example.test").status_code, 200)
        response = self.client.get("/api/worker/my-profile")
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["item"]["name"], "Legacy Worker")
        self.assertEqual(response.get_json()["item"]["trade"], "Masonry")

    def test_worker_directory_deduplicates_multiple_profiles_for_same_account(self):
        worker_id = self.create_user("duplicate-worker@example.test", "Worker", "approved")
        self.assertEqual(self.login("duplicate-worker@example.test").status_code, 200)
        for name in ("Duplicate Worker Old", "Duplicate Worker New"):
            self.client.post("/api/worker-profiles", json={
                "name": name, "phone": "9876543210", "trade": "Masonry",
                "skills": "Brickwork", "exp": 3, "city": "Pune",
                "wage": 800, "teamSize": 1, "availability": "Immediate",
            })
        self.client.post("/api/auth/logout")
        self.assertEqual(self.login().status_code, 200)
        response = self.client.get("/api/worker-profiles")
        matches = [item for item in response.get_json()["items"] if item.get("user_id") == worker_id]
        self.assertEqual(len(matches), 1)

    def test_nearby_worker_search_sorts_by_distance_and_hides_exact_coordinates(self):
        near_id = self.create_user("near-worker@example.test", "Worker", "approved")
        self.assertEqual(self.login("near-worker@example.test").status_code, 200)
        near_response = self.client.post("/api/worker-profiles", json={
            "name": "Nearby Mason", "phone": "9876543210", "trade": "Masonry",
            "skills": "Brickwork", "exp": 4, "city": "Pune", "wage": 850,
            "teamSize": 1, "availability": "Immediate",
            "locationLat": 18.5074, "locationLon": 73.8077,
        })
        self.assertEqual(near_response.status_code, 201, near_response.get_json())
        self.client.post("/api/auth/logout")

        far_id = self.create_user("far-worker@example.test", "Worker", "approved")
        self.assertEqual(self.login("far-worker@example.test").status_code, 200)
        far_response = self.client.post("/api/worker-profiles", json={
            "name": "Far Mason", "phone": "9876543211", "trade": "Masonry",
            "skills": "Brickwork", "exp": 5, "city": "Mumbai", "wage": 900,
            "teamSize": 1, "availability": "Immediate",
            "locationLat": 19.0760, "locationLon": 72.8777,
        })
        self.assertEqual(far_response.status_code, 201, far_response.get_json())
        self.client.post("/api/auth/logout")

        self.assertEqual(self.login().status_code, 200)
        response = self.client.get("/api/worker-profiles?lat=18.5074&lon=73.8077&radius_km=25")
        self.assertEqual(response.status_code, 200, response.get_json())
        payload = response.get_json()
        self.assertTrue(payload["nearby"])
        self.assertEqual(payload["radius_km"], 25)
        self.assertEqual([item["user_id"] for item in payload["items"]], [near_id])
        self.assertEqual(payload["items"][0]["distance_km"], 0.0)
        self.assertNotIn("location_lat", payload["items"][0])
        self.assertNotIn("location_lon", payload["items"][0])
        self.assertNotIn("locationLat", payload["items"][0])
        self.assertNotIn("locationLon", payload["items"][0])

        # Incomplete accounts without a shared work location must not appear in radius results.
        incomplete_id = self.create_user("incomplete-worker@example.test", "Worker", "approved")
        self.assertEqual(self.client.get("/api/worker-profiles?lat=18.5074&lon=73.8077&radius_km=25").status_code, 200)
        self.assertNotIn(incomplete_id, [item.get("user_id") for item in self.client.get("/api/worker-profiles?lat=18.5074&lon=73.8077&radius_km=25").get_json()["items"]])

    def test_public_pwa_manifest_service_worker_icon_and_offline_page(self):
        manifest_response = self.client.get("/manifest.webmanifest")
        self.assertEqual(manifest_response.status_code, 200)
        self.assertIn("application/manifest+json", manifest_response.content_type)
        manifest = manifest_response.get_json()
        self.assertEqual(manifest["name"].split(" — ")[0], "BUILDConnect")
        self.assertEqual(manifest["start_url"], "/?source=pwa")
        self.assertEqual(manifest["display"], "standalone")
        self.assertFalse(manifest["prefer_related_applications"])
        self.assertTrue(any(icon["sizes"] == "192x192" for icon in manifest["icons"]))
        self.assertTrue(any(icon["sizes"] == "512x512" for icon in manifest["icons"]))

        worker = self.client.get("/sw.js")
        self.assertEqual(worker.status_code, 200)
        self.assertIn("Service-Worker-Allowed", worker.headers)
        self.assertIn("event.respondWith", worker.get_data(as_text=True))
        self.assertIn("Never cache API data", worker.get_data(as_text=True))

        icon = self.client.get("/buildconnect-icon.svg")
        self.assertEqual(icon.status_code, 200)
        self.assertIn("image/svg+xml", icon.content_type)
        self.assertIn("<svg", icon.get_data(as_text=True))

        offline = self.client.get("/offline.html")
        self.assertEqual(offline.status_code, 200)
        self.assertIn("internet connection", offline.get_data(as_text=True).lower())

if __name__ == "__main__":
    unittest.main()
