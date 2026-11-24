"""Temporary, token-protected first-Admin recovery entry point.

Temporarily set the Render start command to: gunicorn wsgi:app
After creating the Admin, remove ADMIN_BOOTSTRAP_TOKEN and restore:
gunicorn app:app
"""
import os
import re
import secrets

from flask import jsonify, request
from werkzeug.security import generate_password_hash

from app import app, connect_db, DB_INTEGRITY_ERRORS, now, USE_POSTGRES


@app.post("/api/admin/bootstrap")
def bootstrap_first_admin():
    expected_token = os.environ.get("ADMIN_BOOTSTRAP_TOKEN", "")
    # Require a high-entropy secret; keep the route unavailable unless configured.
    if len(expected_token) < 32:
        return jsonify(error="Admin recovery is not enabled."), 404

    supplied_token = request.headers.get("X-Admin-Bootstrap-Token", "")
    if not supplied_token or not secrets.compare_digest(supplied_token, expected_token):
        return jsonify(error="Not found."), 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Send a JSON object."), 400

    name = str(data.get("name", "")).strip()[:100]
    email = str(data.get("email", "")).strip().lower()[:254]
    password = data.get("password", "")

    if not name:
        return jsonify(error="Admin name is required."), 400
    if not re.fullmatch(r"[^@\\s]+@[^@\\s]+\\.[^@\\s]+", email):
        return jsonify(error="Enter a valid Admin email address."), 400
    if not isinstance(password, str) or len(password) < 14:
        return jsonify(error="Admin password must be at least 14 characters."), 400

    try:
        with connect_db() as db:
            # Serialize concurrent recovery attempts on PostgreSQL.
            if USE_POSTGRES:
                db.execute("SELECT pg_advisory_xact_lock(918273645)")
            if db.execute("SELECT 1 FROM users WHERE role='Admin' LIMIT 1").fetchone():
                return jsonify(error="An Admin account already exists. Recovery is closed."), 409
            existing = db.execute(
                "SELECT id, role FROM users WHERE LOWER(email)=LOWER(?) LIMIT 1",
                (email,),
            ).fetchone()
            if existing:
                return jsonify(
                    error="That email already belongs to an account. No role or account was changed."
                ), 409

            cursor = db.execute(
                """INSERT INTO users(name,email,password_hash,role,status,created_at)
                   VALUES(?,?,?,?,?,?) RETURNING id""",
                (name, email, generate_password_hash(password), "Admin", "approved", now()),
            )
            admin_id = cursor.fetchone()["id"]
    except DB_INTEGRITY_ERRORS:
        return jsonify(error="An account with that email already exists. No Admin was created."), 409

    return jsonify(
        ok=True,
        message="First Admin created. Remove ADMIN_BOOTSTRAP_TOKEN and restore the normal start command.",
        admin_id=admin_id,
        email=email,
        role="Admin",
        status="approved",
    ), 201
