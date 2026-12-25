from __future__ import annotations
import json, os, sqlite3, re, sys, getpass
from datetime import datetime, timezone, timedelta
import hashlib, time, math
from urllib.parse import urlsplit
from functools import wraps
from pathlib import Path
DATABASE_URL = os.environ.get('DATABASE_URL') or os.environ.get('RENDER_DATABASE_URL')
if DATABASE_URL and DATABASE_URL.startswith('postgres://'):
    DATABASE_URL = 'postgresql://' + DATABASE_URL[len('postgres://'):]
USE_POSTGRES = bool(DATABASE_URL)
try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None
    dict_row = None
DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError,) + ((psycopg.IntegrityError,) if psycopg else ())
from flask import Flask, jsonify, request, send_file, send_from_directory, session, g, Response
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get('BUILDCONNECT_DB', BASE_DIR / 'instance' / 'buildconnect.sqlite3'))
if not USE_POSTGRES:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
app = Flask(__name__)
# Set SECRET_KEY in the hosting environment. The random fallback is for local development only.
app.secret_key = os.environ.get('SECRET_KEY') or os.urandom(32)
if os.environ.get('RENDER') and not os.environ.get('SECRET_KEY'):
    raise RuntimeError('SECRET_KEY must be configured in the hosting environment.')

app.config.update(
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('SESSION_COOKIE_SECURE', 'true' if os.environ.get('RENDER') else 'false').lower() == 'true',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)


@app.get('/googleeb914e7eae3a79f3.html')
def google_search_console_verification():
    # Serve Google's exact verification file from the app root.
    return send_from_directory(BASE_DIR, 'googleeb914e7eae3a79f3.html', mimetype='text/html')


@app.get('/.well-known/assetlinks.json')
def android_digital_asset_links():
    # TWA verification file is added only after the Android signing certificate is known.
    assetlinks_path = BASE_DIR / '.well-known' / 'assetlinks.json'
    if not assetlinks_path.is_file():
        return jsonify(error='Android app verification has not been configured yet.'), 404
    return send_file(assetlinks_path, mimetype='application/json')


@app.before_request
def reject_cross_origin_writes():
    # Browser writes must originate from this site. Requests without Origin remain
    # available for trusted non-browser clients; authentication is still required.
    if request.method in {'POST', 'PUT', 'PATCH', 'DELETE'} and request.path.startswith('/api/'):
        origin = request.headers.get('Origin')
        if origin:
            parsed_origin = urlsplit(origin)
            expected_scheme = 'https' if os.environ.get('RENDER') else request.scheme
            if (parsed_origin.scheme != expected_scheme
                    or not parsed_origin.netloc
                    or parsed_origin.netloc.lower() != request.host.lower()
                    or parsed_origin.path not in ('', '/')
                    or parsed_origin.query or parsed_origin.fragment):
                return jsonify(error='Cross-origin request blocked.'), 403
    return None


@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    if request.path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-store'
    if os.environ.get('RENDER'):
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    return response


class DatabaseConnection:
    """Compatibility wrapper for existing SQLite-style parameterized queries."""
    def __init__(self, connection, postgres=False):
        self.connection = connection
        self.postgres = postgres
    def execute(self, sql, params=()):
        if self.postgres:
            sql = sql.replace('?', '%s')
        return self.connection.execute(sql, params)
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                self.connection.commit()
            else:
                self.connection.rollback()
        finally:
            self.connection.close()
        return False


def connect_db():
    if USE_POSTGRES:
        if psycopg is None:
            raise RuntimeError("PostgreSQL is configured but psycopg is not installed.")
        return DatabaseConnection(psycopg.connect(DATABASE_URL, row_factory=dict_row), postgres=True)
    if os.environ.get('RENDER'):
        raise RuntimeError("DATABASE_URL is required on Render; refusing to use temporary SQLite storage.")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return DatabaseConnection(conn)


def init_db():
    if USE_POSTGRES:
        table_sql = [
            """CREATE TABLE IF NOT EXISTS auth_attempts (
                email_key TEXT PRIMARY KEY, window_started DOUBLE PRECISION NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0)""",
            """CREATE TABLE IF NOT EXISTS users (
                id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE, phone TEXT UNIQUE,
                password_hash TEXT NOT NULL, role TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS app_state (
                id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL, updated_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS requests (
                id BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL,
                details TEXT NOT NULL, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS api_events (
                id BIGSERIAL PRIMARY KEY, event TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS work_offers (
                id BIGSERIAL PRIMARY KEY, worker_name TEXT NOT NULL, phone TEXT NOT NULL,
                channel TEXT NOT NULL, job_title TEXT NOT NULL, city TEXT NOT NULL, wage TEXT NOT NULL,
                status TEXT NOT NULL, provider_sid TEXT, error TEXT, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS direct_work_offers (
                id BIGSERIAL PRIMARY KEY, sender_user_id BIGINT NOT NULL, worker_user_id BIGINT NOT NULL,
                job_title TEXT NOT NULL, city TEXT NOT NULL, wage TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending', response_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS idx_direct_work_offers_worker ON direct_work_offers(worker_user_id, id)",
            "CREATE INDEX IF NOT EXISTS idx_direct_work_offers_sender ON direct_work_offers(sender_user_id, id)",
            """CREATE TABLE IF NOT EXISTS organizations (
                id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, created_by BIGINT NOT NULL,
                created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS organization_members (
                organization_id BIGINT NOT NULL, user_id BIGINT NOT NULL, role TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL,
                PRIMARY KEY (organization_id, user_id))""",
            """CREATE TABLE IF NOT EXISTS workspace_records (
                id BIGSERIAL PRIMARY KEY, organization_id BIGINT NOT NULL,
                record_type TEXT NOT NULL, title TEXT NOT NULL, payload TEXT NOT NULL,
                created_by BIGINT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS project_applications (
                id BIGSERIAL PRIMARY KEY, organization_id BIGINT NOT NULL, record_id BIGINT NOT NULL,
                worker_id BIGINT NOT NULL, message TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL, UNIQUE(record_id, worker_id))""",
            """CREATE TABLE IF NOT EXISTS worker_profiles (
                id BIGSERIAL PRIMARY KEY, created_by BIGINT NOT NULL, name TEXT NOT NULL, phone TEXT NOT NULL,
                trade TEXT NOT NULL, skills TEXT NOT NULL DEFAULT '[]', exp INTEGER NOT NULL DEFAULT 0,
                city TEXT NOT NULL, wage INTEGER NOT NULL DEFAULT 0, team_size INTEGER NOT NULL DEFAULT 1,
                availability TEXT NOT NULL, notify_channel TEXT NOT NULL DEFAULT 'sms',
                notify_consent INTEGER NOT NULL DEFAULT 0, location_lat DOUBLE PRECISION, location_lon DOUBLE PRECISION, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS worker_profile_links (
                user_id BIGINT PRIMARY KEY, profile_id BIGINT NOT NULL UNIQUE, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS professional_profiles (
                id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL UNIQUE, category TEXT NOT NULL,
                city TEXT NOT NULL DEFAULT 'Location not provided', specialty TEXT NOT NULL DEFAULT '',
                experience INTEGER NOT NULL DEFAULT 0, rate TEXT NOT NULL DEFAULT 'Contact for rates',
                bio TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS notifications (
                id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL, title TEXT NOT NULL,
                body TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'general', link TEXT NOT NULL DEFAULT '',
                is_read BOOLEAN NOT NULL DEFAULT FALSE, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS site_issues (
                id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL, title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT 'Other',
                site_location TEXT NOT NULL DEFAULT '', priority TEXT NOT NULL DEFAULT 'Medium',
                status TEXT NOT NULL DEFAULT 'reported', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS idx_site_issues_user ON site_issues(user_id, id)",
            """CREATE TABLE IF NOT EXISTS project_assignments (
                id BIGSERIAL PRIMARY KEY, organization_id BIGINT NOT NULL, project_record_id BIGINT NOT NULL,
                assignee_user_id BIGINT NOT NULL, assigned_by BIGINT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                message TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                UNIQUE(project_record_id, assignee_user_id))""",
            "CREATE INDEX IF NOT EXISTS idx_project_assignments_assignee ON project_assignments(assignee_user_id, id)",
            "CREATE INDEX IF NOT EXISTS idx_project_assignments_project ON project_assignments(organization_id, project_record_id)",
            """CREATE TABLE IF NOT EXISTS professional_reviews (
                id BIGSERIAL PRIMARY KEY, professional_user_id BIGINT NOT NULL,
                reviewer_user_id BIGINT NOT NULL, project_record_id BIGINT NOT NULL,
                rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5), comment TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL,
                UNIQUE(professional_user_id, reviewer_user_id, project_record_id))""",
            """CREATE TABLE IF NOT EXISTS admin_audit_log (
                id BIGSERIAL PRIMARY KEY, admin_user_id BIGINT NOT NULL, action TEXT NOT NULL,
                target_type TEXT NOT NULL, target_id BIGINT NOT NULL, details TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON notifications(user_id, id)",
            "CREATE INDEX IF NOT EXISTS idx_professional_reviews_profile_status ON professional_reviews(professional_user_id, status)",
            "CREATE INDEX IF NOT EXISTS idx_professional_profiles_category ON professional_profiles(category)",
            "CREATE INDEX IF NOT EXISTS idx_worker_profiles_created_at ON worker_profiles(id)",
            "CREATE INDEX IF NOT EXISTS idx_workspace_records_org_id_id ON workspace_records(organization_id, id)",
            "CREATE INDEX IF NOT EXISTS idx_project_applications_org_record ON project_applications(organization_id, record_id)",
            "CREATE INDEX IF NOT EXISTS idx_org_members_user_status ON organization_members(user_id, status)"
        ]
        with connect_db() as db:
            for statement in table_sql:
                db.execute(statement)
            columns = {row['column_name'] for row in db.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='users'").fetchall()}
            if 'status' not in columns:
                db.execute("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'")
            if 'phone' not in columns:
                db.execute("ALTER TABLE users ADD COLUMN phone TEXT")
            # Allow accounts registered with a phone number only; existing email addresses are preserved.
            db.execute("ALTER TABLE users ALTER COLUMN email DROP NOT NULL")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone_unique ON users(phone) WHERE phone IS NOT NULL")
            db.execute("ALTER TABLE professional_profiles ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT FALSE")
            # Older deployments created worker_profiles before account linkage was added.
            db.execute("ALTER TABLE worker_profiles ADD COLUMN IF NOT EXISTS created_by BIGINT")
            db.execute("ALTER TABLE worker_profiles ADD COLUMN IF NOT EXISTS location_lat DOUBLE PRECISION")
            db.execute("ALTER TABLE worker_profiles ADD COLUMN IF NOT EXISTS location_lon DOUBLE PRECISION")
            db.execute('''INSERT INTO worker_profile_links(user_id,profile_id,created_at)
                          SELECT u.id,wp.id,wp.created_at FROM users u JOIN worker_profiles wp ON wp.phone=u.phone
                          WHERE u.role='Worker' AND u.status='approved' AND u.phone IS NOT NULL
                          ON CONFLICT(user_id) DO NOTHING''')
            worker_profile_columns = {row['column_name'] for row in db.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='worker_profiles'").fetchall()}
            if 'created_by' in worker_profile_columns:
                db.execute('''INSERT INTO worker_profile_links(user_id,profile_id,created_at)
                              SELECT u.id,wp.id,wp.created_at FROM users u JOIN worker_profiles wp ON wp.created_by=u.id
                              WHERE u.role='Worker' AND u.status='approved'
                              ON CONFLICT(user_id) DO NOTHING''')
            db.execute("UPDATE users SET status='approved' WHERE role='Admin'")
            db.execute(
                """INSERT INTO professional_profiles
                   (user_id,category,city,specialty,experience,rate,bio,created_at,updated_at)
                   SELECT id,
                          CASE WHEN role='Engineer' THEN 'Civil Engineer' ELSE 'Material Supplier' END,
                          'Location not provided',
                          CASE WHEN role='Engineer' THEN 'Civil engineering and construction consultation'
                               ELSE 'Construction materials and procurement' END,
                          0, 'Contact for rates',
                          CASE WHEN role='Engineer' THEN 'Engineer registered on BUILDConnect. Profile details can be updated.'
                               ELSE 'Supplier registered on BUILDConnect. Product and service details can be updated.' END,
                          created_at, created_at
                   FROM users WHERE role IN ('Engineer','Supplier')
                   ON CONFLICT(user_id) DO NOTHING"""
            )
        return
    with connect_db() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS auth_attempts (
            email_key TEXT PRIMARY KEY, window_started REAL NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0)''')
        db.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            email TEXT UNIQUE COLLATE NOCASE, phone TEXT, password_hash TEXT NOT NULL,
            role TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL)''')
        columns_info = db.execute('PRAGMA table_info(users)').fetchall()
        columns = {row['name'] for row in columns_info}
        if 'status' not in columns:
            db.execute("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'")
        if 'phone' not in columns:
            db.execute("ALTER TABLE users ADD COLUMN phone TEXT")
        # Older SQLite databases declared email NOT NULL. Rebuild only that table
        # inside this transaction, copying every user and preserving IDs/passwords.
        email_info = next((column for column in columns_info if column['name'] == 'email'), None)
        if email_info and email_info['notnull']:
            db.execute('''CREATE TABLE users_migration (
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                email TEXT UNIQUE COLLATE NOCASE, phone TEXT, password_hash TEXT NOT NULL,
                role TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL)''')
            db.execute('''INSERT INTO users_migration(id,name,email,phone,password_hash,role,status,created_at)
                          SELECT id,name,email,phone,password_hash,role,status,created_at FROM users''')
            db.execute("DROP TABLE users")
            db.execute("ALTER TABLE users_migration RENAME TO users")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone_unique ON users(phone) WHERE phone IS NOT NULL")
        db.execute("UPDATE users SET status='approved' WHERE role='Admin'")
        db.execute('''CREATE TABLE IF NOT EXISTS app_state (
            id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL, updated_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, target TEXT NOT NULL,
            details TEXT NOT NULL, created_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS api_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS work_offers (
            id INTEGER PRIMARY KEY AUTOINCREMENT, worker_name TEXT NOT NULL, phone TEXT NOT NULL,
            channel TEXT NOT NULL, job_title TEXT NOT NULL, city TEXT NOT NULL, wage TEXT NOT NULL,
            status TEXT NOT NULL, provider_sid TEXT, error TEXT, created_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS direct_work_offers (
            id INTEGER PRIMARY KEY AUTOINCREMENT, sender_user_id INTEGER NOT NULL,
            worker_user_id INTEGER NOT NULL, job_title TEXT NOT NULL, city TEXT NOT NULL,
            wage TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
            response_note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_direct_work_offers_worker ON direct_work_offers(worker_user_id, id)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_direct_work_offers_sender ON direct_work_offers(sender_user_id, id)')
        db.execute('''CREATE TABLE IF NOT EXISTS organizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            created_by INTEGER NOT NULL, created_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS organization_members (
            organization_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
            role TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL, PRIMARY KEY (organization_id, user_id))''')
        db.execute('''CREATE TABLE IF NOT EXISTS workspace_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL,
            record_type TEXT NOT NULL, title TEXT NOT NULL, payload TEXT NOT NULL,
            created_by INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS project_applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL, record_id INTEGER NOT NULL,
            worker_id INTEGER NOT NULL, message TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL, UNIQUE(record_id, worker_id))''')
        db.execute('''CREATE TABLE IF NOT EXISTS worker_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_by INTEGER NOT NULL, name TEXT NOT NULL, phone TEXT NOT NULL,
            trade TEXT NOT NULL, skills TEXT NOT NULL DEFAULT '[]', exp INTEGER NOT NULL DEFAULT 0,
            city TEXT NOT NULL, wage INTEGER NOT NULL DEFAULT 0, team_size INTEGER NOT NULL DEFAULT 1,
            availability TEXT NOT NULL, notify_channel TEXT NOT NULL DEFAULT 'sms',
            notify_consent INTEGER NOT NULL DEFAULT 0, location_lat REAL, location_lon REAL, created_at TEXT NOT NULL)''')
        worker_profile_columns = {row['name'] for row in db.execute('PRAGMA table_info(worker_profiles)').fetchall()}
        if 'location_lat' not in worker_profile_columns:
            db.execute('ALTER TABLE worker_profiles ADD COLUMN location_lat REAL')
        if 'location_lon' not in worker_profile_columns:
            db.execute('ALTER TABLE worker_profiles ADD COLUMN location_lon REAL')
        db.execute('''CREATE TABLE IF NOT EXISTS worker_profile_links (
            user_id INTEGER PRIMARY KEY, profile_id INTEGER NOT NULL UNIQUE, created_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS professional_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL UNIQUE, category TEXT NOT NULL,
            city TEXT NOT NULL DEFAULT 'Location not provided', specialty TEXT NOT NULL DEFAULT '',
            experience INTEGER NOT NULL DEFAULT 0, rate TEXT NOT NULL DEFAULT 'Contact for rates',
            bio TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
            body TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'general', link TEXT NOT NULL DEFAULT '',
            is_read INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS site_issues (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT 'Other',
            site_location TEXT NOT NULL DEFAULT '', priority TEXT NOT NULL DEFAULT 'Medium',
            status TEXT NOT NULL DEFAULT 'reported', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_site_issues_user ON site_issues(user_id, id)')
        db.execute('''CREATE TABLE IF NOT EXISTS project_assignments (
            id INTEGER PRIMARY KEY AUTOINCREMENT, organization_id INTEGER NOT NULL, project_record_id INTEGER NOT NULL,
            assignee_user_id INTEGER NOT NULL, assigned_by INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
            message TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            UNIQUE(project_record_id, assignee_user_id))''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_project_assignments_assignee ON project_assignments(assignee_user_id, id)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_project_assignments_project ON project_assignments(organization_id, project_record_id)')
        db.execute('''CREATE TABLE IF NOT EXISTS professional_reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT, professional_user_id INTEGER NOT NULL,
            reviewer_user_id INTEGER NOT NULL, project_record_id INTEGER NOT NULL,
            rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5), comment TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL,
            UNIQUE(professional_user_id, reviewer_user_id, project_record_id))''')
        db.execute('''CREATE TABLE IF NOT EXISTS admin_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, admin_user_id INTEGER NOT NULL, action TEXT NOT NULL,
            target_type TEXT NOT NULL, target_id INTEGER NOT NULL, details TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL)''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON notifications(user_id, id)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_professional_reviews_profile_status ON professional_reviews(professional_user_id, status)')
        worker_profile_columns = {row['name'] for row in db.execute('PRAGMA table_info(worker_profiles)').fetchall()}
        if 'created_by' not in worker_profile_columns:
            db.execute('ALTER TABLE worker_profiles ADD COLUMN created_by INTEGER')
        db.execute('''INSERT OR IGNORE INTO worker_profile_links(user_id,profile_id,created_at)
                      SELECT u.id,wp.id,wp.created_at FROM users u JOIN worker_profiles wp ON wp.phone=u.phone
                      WHERE u.role='Worker' AND u.status='approved' AND u.phone IS NOT NULL''')
        if 'created_by' in worker_profile_columns:
            db.execute('''INSERT OR IGNORE INTO worker_profile_links(user_id,profile_id,created_at)
                          SELECT u.id,wp.id,wp.created_at FROM users u JOIN worker_profiles wp ON wp.created_by=u.id
                          WHERE u.role='Worker' AND u.status='approved' ''')
        profile_columns = {row['name'] for row in db.execute('PRAGMA table_info(professional_profiles)').fetchall()}
        if 'verified' not in profile_columns:
            db.execute("ALTER TABLE professional_profiles ADD COLUMN verified INTEGER NOT NULL DEFAULT 0")
        db.execute('CREATE INDEX IF NOT EXISTS idx_professional_profiles_category ON professional_profiles(category)')
        db.execute(
            """INSERT OR IGNORE INTO professional_profiles
               (user_id,category,city,specialty,experience,rate,bio,created_at,updated_at)
               SELECT id,
                      CASE WHEN role='Engineer' THEN 'Civil Engineer' ELSE 'Material Supplier' END,
                      'Location not provided',
                      CASE WHEN role='Engineer' THEN 'Civil engineering and construction consultation'
                           ELSE 'Construction materials and procurement' END,
                      0, 'Contact for rates',
                      CASE WHEN role='Engineer' THEN 'Engineer registered on BUILDConnect. Profile details can be updated.'
                           ELSE 'Supplier registered on BUILDConnect. Product and service details can be updated.' END,
                      created_at, created_at
               FROM users WHERE role IN ('Engineer','Supplier')"""
        )
        db.execute('CREATE INDEX IF NOT EXISTS idx_worker_profiles_created_at ON worker_profiles(id)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_workspace_records_org_id_id ON workspace_records(organization_id, id)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_project_applications_org_record ON project_applications(organization_id, record_id)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_org_members_user_status ON organization_members(user_id, status)')


def now():
    return datetime.now(timezone.utc).isoformat()



def safe_user(row):
    return {'id': row['id'], 'name': row['name'], 'email': row['email'], 'phone': row['phone'], 'role': row['role'], 'status': row['status']}


def normalize_indian_phone(value):
    """Normalize an Indian mobile number to +91XXXXXXXXXX, or return None."""
    raw = str(value or '').strip()
    digits = re.sub(r'[^0-9]', '', raw)
    if len(digits) == 10 and digits[0] in '6789':
        return '+91' + digits
    if len(digits) == 12 and digits.startswith('91') and digits[2] in '6789':
        return '+' + digits
    if raw.startswith('+') and len(digits) == 12 and digits.startswith('91') and digits[2] in '6789':
        return '+' + digits
    return None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get('user_id')
        if not user_id:
            return jsonify(error='Authentication required. Please log in.'), 401
        with connect_db() as db:
            user = db.execute('SELECT id,name,email,phone,role,status FROM users WHERE id=?', (user_id,)).fetchone()
        if not user:
            session.clear()
            return jsonify(error='Session expired. Please log in again.'), 401
        if user['status'] != 'approved':
            session.clear()
            return jsonify(error='Account approval is required.'), 403
        g.current_user = safe_user(user)
        return view(*args, **kwargs)
    return wrapped


@app.post('/api/auth/register')
def register():
    data = request.get_json(silent=True) or {}
    name = str(data.get('name', '')).strip()[:100]
    email = str(data.get('email', '')).strip().lower()[:254] or None
    raw_phone = str(data.get('phone', '')).strip()
    phone = normalize_indian_phone(raw_phone) if raw_phone else None
    registration_method = str(data.get('registration_method', '')).strip().lower()
    password = data.get('password', '')
    role = str(data.get('role', 'Homeowner')).strip().title()
    professional_city = str(data.get('professional_city', '')).strip()[:100] or 'Location not provided'
    professional_specialty = str(data.get('professional_specialty', '')).strip()[:120]
    allowed_roles = {'Homeowner', 'Engineer', 'Contractor', 'Worker', 'Supplier'}
    valid_email = bool(email and re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email))
    if not name:
        return jsonify(error='Enter your full name.'), 400
    if registration_method == 'email':
        if not valid_email:
            return jsonify(error='Enter a valid email address.'), 400
        phone = None
    elif registration_method == 'mobile':
        if not phone:
            return jsonify(error='Enter a valid 10-digit Indian mobile number.'), 400
        email = None
    else:
        # Backward compatibility for existing clients that submit both fields.
        if not valid_email and not phone:
            return jsonify(error='Register using either a valid email address or an Indian mobile number.'), 400
        if email and not valid_email:
            return jsonify(error='Enter a valid email address.'), 400
        if raw_phone and not phone:
            return jsonify(error='Enter a valid 10-digit Indian mobile number.'), 400
    if not isinstance(password, str) or len(password) < 10:
        return jsonify(error='Password must be at least 10 characters long.'), 400
    if role not in allowed_roles:
        return jsonify(error='Choose a valid account role.'), 400
    if role in {'Engineer', 'Supplier'} and professional_city == 'Location not provided':
        return jsonify(error='Enter your city so your professional directory profile has a location.'), 400
    try:
        with connect_db() as db:
            cur = db.execute(
                'INSERT INTO users(name,email,phone,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?,?) RETURNING id',
                (name, email, phone, generate_password_hash(password), role, 'pending', now())
            )
            user_id = cur.fetchone()['id']
            if role in {'Engineer', 'Supplier'}:
                category = 'Civil Engineer' if role == 'Engineer' else 'Material Supplier'
                default_specialty = (
                    'Civil engineering and construction consultation'
                    if role == 'Engineer' else 'Construction materials and procurement'
                )
                default_bio = (
                    'Engineer registered on BUILDConnect. Contact for professional services.'
                    if role == 'Engineer' else 'Supplier registered on BUILDConnect. Contact for material availability and quotations.'
                )
                stamp = now()
                db.execute(
                    '''INSERT INTO professional_profiles
                       (user_id,category,city,specialty,experience,rate,bio,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO NOTHING''',
                    (user_id, category, professional_city, professional_specialty or default_specialty,
                     0, 'Contact for rates', default_bio, stamp, stamp)
                )
            row = db.execute('SELECT id,name,email,phone,role FROM users WHERE id=?', (user_id,)).fetchone()
    except DB_INTEGRITY_ERRORS:
        return jsonify(error='An account with this email or mobile number already exists. Please log in.'), 409
    return jsonify(message='Registration received. An Admin must approve your account before you can log in.'), 202


@app.post('/api/auth/login')
def login():
    data = request.get_json(silent=True) or {}
    identifier = str(data.get('identifier', data.get('email', ''))).strip()[:254]
    email = identifier.lower()
    phone = normalize_indian_phone(identifier)
    password = data.get('password', '')
    # Hash the identifier before using it as a rate-limit key; never store it raw.
    rate_key_value = phone or email
    email_key = hashlib.sha256(rate_key_value.encode('utf-8')).hexdigest()
    current_time = time.time()
    window_seconds = 15 * 60
    max_attempts = 8
    with connect_db() as db:
        attempt = db.execute('SELECT window_started, attempts FROM auth_attempts WHERE email_key=?', (email_key,)).fetchone()
        if attempt and current_time - attempt['window_started'] < window_seconds and attempt['attempts'] >= max_attempts:
            return jsonify(error='Too many failed login attempts. Please wait 15 minutes before trying again.'), 429
        if attempt and current_time - attempt['window_started'] >= window_seconds:
            db.execute('DELETE FROM auth_attempts WHERE email_key=?', (email_key,))
        if phone:
            row = db.execute('SELECT * FROM users WHERE phone=?', (phone,)).fetchone()
        elif re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
            row = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
        else:
            row = None
    if not row or not isinstance(password, str) or not check_password_hash(row['password_hash'], password):
        with connect_db() as db:
            db.execute('''INSERT INTO auth_attempts(email_key, window_started, attempts) VALUES(?,?,1)
                          ON CONFLICT(email_key) DO UPDATE SET
                          window_started=CASE WHEN ? - auth_attempts.window_started >= ? THEN ? ELSE auth_attempts.window_started END,
                          attempts=CASE WHEN ? - auth_attempts.window_started >= ? THEN 1 ELSE auth_attempts.attempts + 1 END''',
                       (email_key, current_time, current_time, window_seconds, current_time, current_time, window_seconds))
        return jsonify(error='Invalid email/mobile number or password.'), 401
    with connect_db() as db:
        db.execute('DELETE FROM auth_attempts WHERE email_key=?', (email_key,))
    if row['status'] != 'approved':
        return jsonify(error='Your account is awaiting Admin approval. Please try again after it is approved.'), 403
    session.clear()
    session['user_id'] = row['id']
    session.permanent = True
    return jsonify(user=safe_user(row))


@app.get('/api/me')
def who_am_i():
    user_id = session.get('user_id')
    if not user_id:
        return jsonify(user=None), 200
    with connect_db() as db:
        row = db.execute('SELECT id,name,email,phone,role,status FROM users WHERE id=?', (user_id,)).fetchone()
    if not row:
        session.clear()
        return jsonify(user=None), 200
    if row['status'] != 'approved':
        session.clear()
        return jsonify(user=None), 200
    return jsonify(user=safe_user(row))


@app.get('/api/admin/pending-users')
@login_required
def pending_users():
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        rows = db.execute("SELECT id,name,email,role,created_at FROM users WHERE status='pending' ORDER BY id").fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.post('/api/admin/users/<int:user_id>/approve')
@login_required
def approve_user(user_id):
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        cur = db.execute("UPDATE users SET status='approved' WHERE id=? AND role!='Admin' AND status='pending'", (user_id,))
    if cur.rowcount != 1:
        return jsonify(error='Pending user not found.'), 404
    with connect_db() as db:
        create_user_notification(db, user_id, 'BUILDConnect account approved',
                                 'Your account is approved. You can now sign in.', 'account', '/')
        db.execute(
            'INSERT INTO admin_audit_log(admin_user_id,action,target_type,target_id,details,created_at) VALUES(?,?,?,?,?,?)',
            (g.current_user['id'], 'approve_user', 'user', user_id, 'Account approval', now())
        )
    return jsonify(ok=True, message='User approved.')


@app.post('/api/auth/logout')
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get('/manifest.webmanifest')
def pwa_manifest():
    response = send_file(BASE_DIR / 'manifest.webmanifest',
                         mimetype='application/manifest+json', max_age=0)
    response.headers['Cache-Control'] = 'no-cache'
    return response


@app.get('/sw.js')
def pwa_service_worker():
    response = send_file(BASE_DIR / 'sw.js', mimetype='application/javascript', max_age=0)
    response.headers['Cache-Control'] = 'no-cache'
    response.headers['Service-Worker-Allowed'] = '/'
    return response


@app.get('/offline.html')
def pwa_offline_page():
    response = send_file(BASE_DIR / 'offline.html', mimetype='text/html', max_age=0)
    response.headers['Cache-Control'] = 'no-cache'
    return response


@app.get('/buildconnect-icon.svg')
def pwa_icon():
    return send_file(BASE_DIR / 'buildconnect-icon.svg',
                     mimetype='image/svg+xml', max_age=31536000)


@app.get('/')
def index():
    # Serve the React/JSX HTML directly; Jinja would parse JavaScript curly braces.
    return send_file(BASE_DIR / 'templates' / 'index.html')



def organization_membership(db, organization_id, user_id):
    """Return an active, explicitly granted organization membership, or None."""
    organization = db.execute('SELECT id FROM organizations WHERE id=?', (organization_id,)).fetchone()
    if not organization:
        return None
    return db.execute(
        "SELECT role, status FROM organization_members WHERE organization_id=? AND user_id=? AND status='active'",
        (organization_id, user_id)
    ).fetchone()


def can_manage_workspace(role):
    return role in {'org_owner', 'org_admin'}


def workspace_account_error():
    """Workers use the application portal, not organization management screens/APIs."""
    if g.current_user['role'] == 'Worker':
        return jsonify(error='Worker accounts can browse projects and apply for work in the Worker Portal; organization workspace access is not available.'), 403
    return None


@app.get('/api/organizations')
@login_required
def list_organizations():
    guard = workspace_account_error()
    if guard:
        return guard
    with connect_db() as db:
        rows = db.execute('''SELECT o.id, o.name, o.created_at, m.role AS membership_role
                             FROM organizations o JOIN organization_members m ON m.organization_id=o.id
                             WHERE m.user_id=? AND m.status='active' ORDER BY o.id''',
                          (g.current_user['id'],)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.post('/api/organizations')
@login_required
def create_organization():
    guard = workspace_account_error()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    name = str(data.get('name', '')).strip()
    if not name or len(name) > 120:
        return jsonify(error='Organization name must contain 1 to 120 characters.'), 400
    stamp = now()
    with connect_db() as db:
        cur = db.execute('INSERT INTO organizations(name,created_by,created_at) VALUES(?,?,?) RETURNING id',
                         (name, g.current_user['id'], stamp))
        organization_id = cur.fetchone()['id']
        db.execute('''INSERT INTO organization_members(organization_id,user_id,role,status,created_at)
                      VALUES(?,?,?,?,?)''',
                   (organization_id, g.current_user['id'], 'org_owner', 'active', stamp))
    return jsonify(ok=True, organization={'id': organization_id, 'name': name, 'role': 'org_owner'}), 201


@app.get('/api/organizations/<int:organization_id>/members')
@login_required
def list_organization_members(organization_id):
    guard = workspace_account_error()
    if guard:
        return guard
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        rows = db.execute('''SELECT u.id, u.name, u.email, m.role, m.status, m.created_at
                             FROM organization_members m JOIN users u ON u.id=m.user_id
                             WHERE m.organization_id=? ORDER BY u.id''', (organization_id,)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.post('/api/organizations/<int:organization_id>/members')
@login_required
def add_organization_member(organization_id):
    guard = workspace_account_error()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    email = str(data.get('email', '')).strip().lower()[:254]
    role = str(data.get('role', 'member')).strip().lower()
    if role not in {'org_admin', 'editor', 'member', 'viewer'}:
        return jsonify(error='Role must be org_admin, editor, member, or viewer; ownership cannot be assigned.'), 400
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership or not can_manage_workspace(membership['role']):
            return jsonify(error='Organization owner or admin access is required.'), 403
        target = db.execute("SELECT id,status FROM users WHERE email=?", (email,)).fetchone()
        if not target or target['status'] != 'approved':
            return jsonify(error='An approved user with that email was not found.'), 404
        existing = db.execute("SELECT role,status FROM organization_members WHERE organization_id=? AND user_id=?",
                              (organization_id, target['id'])).fetchone()
        # Never allow a membership upsert to demote or replace the owner.
        if existing and existing['role'] == 'org_owner':
            return jsonify(error='The workspace owner role cannot be changed through member management.'), 400
        if role == 'org_admin' and membership['role'] != 'org_owner':
            return jsonify(error='Only the workspace owner can appoint workspace admins.'), 403
        if existing and existing['role'] == 'org_admin' and membership['role'] != 'org_owner':
            return jsonify(error='Only the workspace owner can change an admin membership.'), 403
        stamp = now()
        try:
            db.execute('''INSERT INTO organization_members(organization_id,user_id,role,status,created_at)
                          VALUES(?,?,?,?,?) ON CONFLICT(organization_id,user_id) DO UPDATE SET
                          role=excluded.role,status='active' ''',
                       (organization_id, target['id'], role, 'active', stamp))
        except DB_INTEGRITY_ERRORS:
            return jsonify(error='Could not add this member.'), 409
    return jsonify(ok=True, user_id=target['id'], role=role), 200


@app.get('/api/organizations/<int:organization_id>/records')
@login_required
def list_workspace_records(organization_id):
    guard = workspace_account_error()
    if guard:
        return guard
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        rows = db.execute('''SELECT id,organization_id,record_type,title,payload,created_by,created_at,updated_at
                             FROM workspace_records WHERE organization_id=? ORDER BY id DESC LIMIT 500''',
                          (organization_id,)).fetchall()
    items = [{**dict(row), 'payload': json.loads(row['payload'])} for row in rows]
    return jsonify(items=items)



def worker_profile_json(row):
    item = dict(row)
    item['skills'] = json.loads(item.pop('skills'))
    item.pop('location_lat', None)
    item.pop('location_lon', None)
    item.pop('created_by', None)
    item['verified'] = False
    item['rating'] = None
    item['status'] = 'Available'
    return item


@app.get('/api/worker-profiles')
@login_required
def list_worker_profiles():
    """List existing workforce profiles plus approved Worker accounts.
    A Worker account is listed even before its detailed profile is completed,
    and receives its real account ID so workspace invitations reach the right user.
    """
    with connect_db() as db:
        rows = db.execute('''SELECT wp.id, wp.name, wp.phone, wp.trade, wp.skills, wp.exp, wp.city,
                                    wp.wage, wp.team_size, wp.availability, wp.notify_channel,
                                    wp.notify_consent, wp.location_lat, wp.location_lon, wp.created_at,
                                    COALESCE(
                                      (SELECT u.id FROM worker_profile_links l JOIN users u ON u.id=l.user_id
                                       WHERE l.profile_id=wp.id AND u.role='Worker' AND u.status='approved' LIMIT 1),
                                      (SELECT u.id FROM users u WHERE u.role='Worker' AND u.status='approved'
                                       AND u.phone IS NOT NULL AND u.phone=wp.phone LIMIT 1)
                                    ) AS user_id
                             FROM worker_profiles wp ORDER BY wp.id DESC LIMIT 1000''').fetchall()
        accounts = db.execute('''SELECT u.id, u.name FROM users u
                                WHERE u.role='Worker' AND u.status='approved'
                                  AND NOT EXISTS (SELECT 1 FROM worker_profile_links l WHERE l.user_id=u.id)
                                  AND NOT EXISTS (SELECT 1 FROM worker_profiles wp
                                                  WHERE u.phone IS NOT NULL AND wp.phone=u.phone)
                                ORDER BY LOWER(u.name), u.id LIMIT 1000''').fetchall()
    has_lat, has_lon = 'lat' in request.args, 'lon' in request.args
    if has_lat != has_lon:
        return jsonify(error='Provide both latitude and longitude for nearby search.'), 400
    origin_lat = request.args.get('lat', type=float)
    origin_lon = request.args.get('lon', type=float)
    radius_km = request.args.get('radius_km', default=25, type=float)
    use_nearby = has_lat and has_lon
    if use_nearby and (origin_lat is None or origin_lon is None):
        return jsonify(error='Invalid location coordinates.'), 400
    if use_nearby and (not -90 <= origin_lat <= 90 or not -180 <= origin_lon <= 180):
        return jsonify(error='Invalid location coordinates.'), 400
    if not 1 <= radius_km <= 200:
        return jsonify(error='Distance radius must be between 1 and 200 km.'), 400
    items, seen_users, seen_phones = [], set(), set()
    for row in rows:
        user_id = row['user_id']
        phone_key = re.sub(r'\\D', '', str(row['phone'] or ''))[-10:]
        if user_id and user_id in seen_users:
            continue
        if phone_key and phone_key in seen_phones:
            continue
        if user_id:
            seen_users.add(user_id)
        if phone_key:
            seen_phones.add(phone_key)
        item = worker_profile_json(row)
        item['id'] = 'profile-' + str(item['id'])
        item['user_id'] = user_id
        item['teamSize'] = item.pop('team_size')
        item['notifyChannel'] = 'in_app'
        item.pop('notify_consent', None)
        item['notifyConsent'] = False
        item['profile_complete'] = True
        if use_nearby and row['location_lat'] is not None and row['location_lon'] is not None:
            lat1, lon1, lat2, lon2 = map(math.radians, (origin_lat, origin_lon, row['location_lat'], row['location_lon']))
            delta_lat, delta_lon = lat2 - lat1, lon2 - lon1
            haversine = math.sin(delta_lat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(delta_lon / 2) ** 2
            distance = 6371.0088 * 2 * math.asin(min(1, math.sqrt(haversine)))
            item['distance_km'] = round(distance, 1)
            if distance > radius_km:
                continue
        else:
            item['distance_km'] = None
            if use_nearby:
                continue
        items.append(item)
    for account in accounts:
        if use_nearby:
            continue
        if account['id'] in seen_users:
            continue
        items.append({
            'id': 'account-' + str(account['id']),
            'user_id': account['id'],
            'name': account['name'],
            'phone': '',
            'trade': 'Profile incomplete',
            'skills': [],
            'exp': 0,
            'city': 'Location not provided',
            'wage': 0,
            'teamSize': 1,
            'availability': 'Complete profile',
            'notifyChannel': 'in_app',
            'notifyConsent': False,
            'created_at': '',
            'verified': False,
            'rating': None,
            'status': 'Profile incomplete',
            'profile_complete': False,
        })
    if use_nearby:
        items.sort(key=lambda item: (item.get('distance_km') is None, item.get('distance_km') if item.get('distance_km') is not None else float('inf')))
    return jsonify(items=items, nearby=use_nearby, radius_km=radius_km if use_nearby else None)


@app.get('/api/professional-profiles')
@login_required
def list_professional_profiles():
    """List approved Engineer and Supplier accounts in the professional directory."""
    with connect_db() as db:
        rows = db.execute('''SELECT u.id AS user_id, u.name, u.role, p.category, p.city,
                                    p.specialty, p.experience, p.rate, p.bio, p.verified, p.created_at,
                                    (SELECT AVG(r.rating) FROM professional_reviews r
                                     WHERE r.professional_user_id=u.id AND r.status='approved') AS rating
                             FROM users u
                             JOIN professional_profiles p ON p.user_id=u.id
                             WHERE u.status='approved' AND u.role IN ('Engineer','Supplier')
                             ORDER BY p.created_at DESC, LOWER(u.name)''').fetchall()
    items = []
    for row in rows:
        items.append({
            'id': 'account-' + str(row['user_id']),
            'name': row['name'],
            'category': row['category'],
            'city': row['city'],
            'exp': row['experience'],
            'specialty': row['specialty'],
            'rate': row['rate'],
            'bio': row['bio'],
            'verified': bool(row['verified']),
            'rating': round(float(row['rating']), 1) if row['rating'] is not None else None,
            'user_id': row['user_id'],
        })
    query = str(request.args.get('q', '')).strip().lower()[:100]
    category = str(request.args.get('category', '')).strip()[:60]
    city = str(request.args.get('city', '')).strip().lower()[:100]
    if category:
        items = [item for item in items if item['category'].lower() == category.lower()]
    if city:
        items = [item for item in items if city in item['city'].lower()]
    if query:
        items = [item for item in items if any(query in str(item.get(key) or '').lower()
                 for key in ('name', 'category', 'city', 'specialty', 'bio'))]
    return jsonify(items=items)


@app.get('/api/worker/my-profile')
@login_required
def get_my_worker_profile():
    """Return the signed-in worker's profile without exposing other workers' records."""
    if g.current_user['role'] != 'Worker':
        return jsonify(error='Only Worker accounts can view their own worker profile.'), 403
    with connect_db() as db:
        user = db.execute('SELECT phone FROM users WHERE id=?', (g.current_user['id'],)).fetchone()
        account_phone = normalize_indian_phone(user['phone']) if user and user['phone'] else None
        linked_profile = db.execute('SELECT profile_id FROM worker_profile_links WHERE user_id=?',
                                    (g.current_user['id'],)).fetchone()
        linked_profile_id = linked_profile['profile_id'] if linked_profile else None
        # Avoid testing nullable bind parameters with "IS NOT NULL". PostgreSQL cannot
        # infer a type for a standalone placeholder in that expression (IndeterminateDatatype).
        # Build only the predicates for identifiers that are actually available.
        profile_conditions = []
        profile_params = []
        if linked_profile_id is not None:
            profile_conditions.append("id=?")
            profile_params.append(linked_profile_id)
        if account_phone:
            profile_conditions.append("phone=?")
            profile_params.append(account_phone)

        row = None
        if profile_conditions:
            order_by = "id DESC"
            if linked_profile_id is not None:
                order_by = "CASE WHEN id=? THEN 0 ELSE 1 END, id DESC"
                profile_params.append(linked_profile_id)
            row = db.execute(
                f'''SELECT id,name,phone,trade,skills,exp,city,wage,team_size,
                           availability,notify_channel,notify_consent,created_at
                    FROM worker_profiles
                    WHERE {" OR ".join(profile_conditions)}
                    ORDER BY {order_by}
                    LIMIT 1''',
                tuple(profile_params)
            ).fetchone()
    if not row:
        return jsonify(item=None), 200
    item = worker_profile_json(row)
    item['id'] = 'profile-' + str(item['id'])
    item['teamSize'] = item.pop('team_size')
    item['notifyChannel'] = item.pop('notify_channel')
    item['notifyConsent'] = bool(item.pop('notify_consent'))
    return jsonify(item=item)


@app.post('/api/worker-profiles')
@login_required
def create_worker_profile():
    data = request.get_json(silent=True) or {}
    name = str(data.get('name', '')).strip()[:100]
    phone = normalize_indian_phone(data.get('phone'))
    trade = str(data.get('trade', '')).strip()[:80]
    city = str(data.get('city', '')).strip()[:100]
    availability = str(data.get('availability', 'Immediate')).strip()[:60]
    channel = 'in_app'
    try:
        location_lat = float(data['locationLat']) if data.get('locationLat') not in (None, '') else None
        location_lon = float(data['locationLon']) if data.get('locationLon') not in (None, '') else None
    except (TypeError, ValueError):
        return jsonify(error='Location coordinates are invalid. Please share your location again.'), 400
    if (location_lat is None) != (location_lon is None) or (location_lat is not None and (not -90 <= location_lat <= 90 or not -180 <= location_lon <= 180)):
        return jsonify(error='Location coordinates are invalid. Please share your location again.'), 400
    try:
        exp = int(data.get('exp', 0))
        wage = int(data.get('wage', 0))
        team_size = int(data.get('teamSize', 1))
    except (TypeError, ValueError):
        return jsonify(error='Experience, wage, and team size must be whole numbers.'), 400
    raw_skills = data.get('skills', [])
    if isinstance(raw_skills, str):
        skills = [part.strip()[:80] for part in raw_skills.split(',') if part.strip()][:30]
    elif isinstance(raw_skills, list):
        skills = [str(part).strip()[:80] for part in raw_skills if str(part).strip()][:30]
    else:
        return jsonify(error='Skills must be a list or comma-separated text.'), 400
    if not name or not phone or not trade or not city or not availability:
        return jsonify(error='Name, valid Indian mobile number, trade, city, and availability are required.'), 400
    if exp < 0 or exp > 70 or wage < 0 or wage > 10000000 or team_size < 1 or team_size > 10000:
        return jsonify(error='Enter valid experience, wage, and team size values.'), 400
        # Consent must be an actual JSON boolean. Values such as the string "false"
    # must never be treated as an affirmative opt-in.
    notify_consent = data.get('notifyConsent', False) is True
    stamp = now()
    with connect_db() as db:
        linked_profile = None
        if g.current_user['role'] == 'Worker':
            linked_profile = db.execute('SELECT profile_id FROM worker_profile_links WHERE user_id=?',
                                        (g.current_user['id'],)).fetchone()
        if linked_profile:
            profile_id = linked_profile['profile_id']
            db.execute('''UPDATE worker_profiles
                          SET created_by=?,name=?,phone=?,trade=?,skills=?,exp=?,city=?,wage=?,team_size=?,
                              availability=?,notify_channel=?,notify_consent=?,location_lat=?,location_lon=?,created_at=?
                          WHERE id=?''',
                       (g.current_user['id'], name, phone, trade, json.dumps(skills, ensure_ascii=False),
                        exp, city, wage, team_size, availability, channel, int(notify_consent), location_lat, location_lon, stamp, profile_id))
        else:
            cur = db.execute('''INSERT INTO worker_profiles
                                (created_by,name,phone,trade,skills,exp,city,wage,team_size,availability,
                                 notify_channel,notify_consent,location_lat,location_lon,created_at)
                                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id''',
                             (g.current_user['id'], name, phone, trade, json.dumps(skills, ensure_ascii=False),
                              exp, city, wage, team_size, availability, channel, int(notify_consent), location_lat, location_lon, stamp))
            profile_id = cur.fetchone()['id']
        if g.current_user['role'] == 'Worker':
            db.execute('''INSERT INTO worker_profile_links(user_id,profile_id,created_at)
                          VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET
                          profile_id=excluded.profile_id,created_at=excluded.created_at''',
                       (g.current_user['id'], profile_id, stamp))
        row = db.execute('''SELECT id,name,phone,trade,skills,exp,city,wage,team_size,
                                   availability,notify_channel,notify_consent,location_lat,location_lon,created_at
                            FROM worker_profiles WHERE id=?''', (profile_id,)).fetchone()
    item = worker_profile_json(row)
    item['id'] = 'profile-' + str(item['id'])
    item['teamSize'] = item.pop('team_size')
    item['notifyChannel'] = item.pop('notify_channel')
    item['notifyConsent'] = bool(item.pop('notify_consent'))
    return jsonify(ok=True, item=item, message='Worker profile saved and added to the workforce directory.'), 201


@app.get('/api/worker/projects')
@login_required
def list_worker_projects():
    if g.current_user['role'] != 'Worker':
        return jsonify(error='Only approved Worker accounts can browse projects available for applications.'), 403
    with connect_db() as db:
        rows = db.execute("""SELECT id, organization_id, title, payload, created_at FROM workspace_records
                             WHERE record_type='project' ORDER BY id DESC LIMIT 1000""").fetchall()
        applications = db.execute('SELECT record_id, status FROM project_applications WHERE worker_id=?',
                                  (g.current_user['id'],)).fetchall()
    applied = {row['record_id']: row['status'] for row in applications}
    items = []
    for row in rows:
        payload = json.loads(row['payload'])
        if payload.get('open_for_workers') is not True or str(payload.get('status', '')).lower() == 'completed':
            continue
        items.append({'id': row['id'], 'organization_id': row['organization_id'], 'title': row['title'],
                      'location': str(payload.get('location', ''))[:200],
                      'status': str(payload.get('status', 'Planning'))[:60],
                      'trade': str(payload.get('worker_trade', 'Any trade'))[:80],
                      'description': str(payload.get('work_description', ''))[:1000],
                      'pay': str(payload.get('worker_pay', 'Discuss with project owner'))[:100],
                      'created_at': row['created_at'], 'application_status': applied.get(row['id'])})
    return jsonify(items=items)


@app.post('/api/worker/projects/<int:record_id>/apply')
@login_required
def apply_for_worker_project(record_id):
    if g.current_user['role'] != 'Worker':
        return jsonify(error='Only Worker accounts can apply to projects.'), 403
    data = request.get_json(silent=True) or {}
    message = str(data.get('message', '')).strip()[:1000]
    with connect_db() as db:
        row = db.execute("""SELECT id, organization_id, payload FROM workspace_records
                            WHERE id=? AND record_type='project'""", (record_id,)).fetchone()
        if not row:
            return jsonify(error='Project not found.'), 404
        payload = json.loads(row['payload'])
        if payload.get('open_for_workers') is not True or str(payload.get('status', '')).lower() == 'completed':
            return jsonify(error='This project is not accepting worker applications.'), 403
        try:
            db.execute("""INSERT INTO project_applications
                          (organization_id, record_id, worker_id, message, status, created_at)
                          VALUES(?,?,?,?,?,?)""",
                       (row['organization_id'], record_id, g.current_user['id'], message, 'pending', now()))
        except DB_INTEGRITY_ERRORS:
            return jsonify(error='You have already applied to this project.'), 409
        owner = db.execute('SELECT created_by FROM workspace_records WHERE id=?', (record_id,)).fetchone()
        if owner and owner['created_by'] != g.current_user['id']:
            worker_contact = db.execute('SELECT phone FROM users WHERE id=?', (g.current_user['id'],)).fetchone()
            application_notice = g.current_user['name'] + ' applied to project #' + str(row['id']) + '.'
            if worker_contact and worker_contact['phone']:
                application_notice += ' Worker phone: ' + worker_contact['phone']
            create_user_notification(db, owner['created_by'], 'New worker application',
                                     application_notice, 'application', '/')
    return jsonify(ok=True, message='Application submitted to the project owner.'), 201


@app.get('/api/worker/applications')
@login_required
def list_my_worker_applications():
    if g.current_user['role'] != 'Worker':
        return jsonify(error='Only Worker accounts can view worker applications.'), 403
    with connect_db() as db:
        rows = db.execute("""SELECT a.id, a.record_id, a.status, a.message, a.created_at, r.title,
                                    o.name AS workspace_name
                             FROM project_applications a JOIN workspace_records r ON r.id=a.record_id
                             JOIN organizations o ON o.id=a.organization_id
                             WHERE a.worker_id=? ORDER BY a.id DESC LIMIT 500""",
                          (g.current_user['id'],)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.get('/api/organizations/<int:organization_id>/applications')
@login_required
def list_workspace_applications(organization_id):
    guard = workspace_account_error()
    if guard:
        return guard
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        if membership['role'] not in {'org_owner', 'org_admin', 'editor'}:
            return jsonify(error='You cannot view project applications in this workspace.'), 403
        rows = db.execute("""SELECT a.id, a.record_id, a.worker_id, a.message, a.status, a.created_at,
                                    u.name AS worker_name, u.email AS worker_email,
                                    u.phone AS worker_phone, r.title AS project_title,
                                    wp.trade AS worker_trade, wp.skills AS worker_skills,
                                    wp.exp AS worker_experience, wp.city AS worker_city,
                                    wp.availability AS worker_availability, wp.wage AS worker_expected_wage
                             FROM project_applications a JOIN users u ON u.id=a.worker_id
                             LEFT JOIN worker_profile_links wpl ON wpl.user_id=u.id
                             LEFT JOIN worker_profiles wp ON wp.id=wpl.profile_id
                             JOIN workspace_records r ON r.id=a.record_id
                             WHERE a.organization_id=? ORDER BY a.id DESC LIMIT 500""",
                          (organization_id,)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.put('/api/organizations/<int:organization_id>/applications/<int:application_id>')
@login_required
def update_workspace_application(organization_id, application_id):
    guard = workspace_account_error()
    if guard:
        return guard
    data = request.get_json(silent=True)
    status = str((data or {}).get('status', '')).strip().lower() if isinstance(data, dict) else ''
    if status not in {'pending', 'accepted', 'rejected'}:
        return jsonify(error='Application status must be pending, accepted, or rejected.'), 400
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        if membership['role'] not in {'org_owner', 'org_admin', 'editor'}:
            return jsonify(error='You cannot manage project applications in this workspace.'), 403
        cur = db.execute(
            'UPDATE project_applications SET status=? WHERE id=? AND organization_id=?',
            (status, application_id, organization_id)
        )
        if cur.rowcount != 1:
            return jsonify(error='Project application not found in this workspace.'), 404
        row = db.execute(
            'SELECT id, record_id, worker_id, status FROM project_applications WHERE id=? AND organization_id=?',
            (application_id, organization_id)
        ).fetchone()
        create_user_notification(db, row['worker_id'], 'Application ' + status,
                                 'Your application status has changed to ' + status + '.',
                                 'application', '/')
    return jsonify(ok=True, item=dict(row))


@app.get('/api/my/assignments')
@login_required
def list_my_project_assignments():
    with connect_db() as db:
        rows = db.execute("""SELECT a.id, a.organization_id, a.project_record_id, a.status, a.message,
                                    a.created_at, a.updated_at, r.title AS project_title,
                                    o.name AS workspace_name, u.name AS assigned_by_name
                             FROM project_assignments a
                             JOIN workspace_records r ON r.id=a.project_record_id
                             JOIN organizations o ON o.id=a.organization_id
                             JOIN users u ON u.id=a.assigned_by
                             WHERE a.assignee_user_id=? ORDER BY a.id DESC LIMIT 200""",
                          (g.current_user['id'],)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.patch('/api/my/assignments/<int:assignment_id>')
@login_required
def respond_to_project_assignment(assignment_id):
    data = request.get_json(silent=True) or {}
    status = str(data.get('status', '')).strip().lower()
    if status not in {'accepted', 'declined'}:
        return jsonify(error='Assignment response must be accepted or declined.'), 400
    with connect_db() as db:
        row = db.execute("""SELECT id, assigned_by, status, project_record_id
                            FROM project_assignments
                            WHERE id=? AND assignee_user_id=?""",
                         (assignment_id, g.current_user['id'])).fetchone()
        if not row:
            return jsonify(error='Assignment not found.'), 404
        if row['status'] != 'pending':
            return jsonify(error='This assignment has already been responded to.'), 409
        db.execute("""UPDATE project_assignments SET status=?, updated_at=?
                      WHERE id=? AND assignee_user_id=? AND status='pending'""",
                   (status, now(), assignment_id, g.current_user['id']))
        response_message = g.current_user['name'] + ' ' + status + ' the project assignment.'
        if status == 'accepted':
            worker_contact = db.execute('SELECT phone FROM users WHERE id=?', (g.current_user['id'],)).fetchone()
            if worker_contact and worker_contact['phone']:
                response_message += ' Worker phone: ' + worker_contact['phone']
        create_user_notification(db, row['assigned_by'], 'Project assignment ' + status,
                                 response_message, 'assignment', '/')
    return jsonify(ok=True, assignment_id=assignment_id, status=status)


@app.get('/api/organizations/<int:organization_id>/assignments')
@login_required
def list_workspace_assignments(organization_id):
    guard = workspace_account_error()
    if guard:
        return guard
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        if membership['role'] not in {'org_owner', 'org_admin', 'editor'}:
            return jsonify(error='You cannot view project assignments in this workspace.'), 403
        rows = db.execute("""SELECT a.id, a.project_record_id, a.assignee_user_id, a.status, a.message,
                                    a.created_at, a.updated_at, r.title AS project_title,
                                    u.name AS assignee_name, u.role AS assignee_role,
                                    CASE WHEN a.status='accepted' THEN u.phone ELSE NULL END AS assignee_phone
                             FROM project_assignments a
                             JOIN workspace_records r ON r.id=a.project_record_id
                             JOIN users u ON u.id=a.assignee_user_id
                             WHERE a.organization_id=? ORDER BY a.id DESC LIMIT 500""",
                          (organization_id,)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.post('/api/organizations/<int:organization_id>/projects/<int:record_id>/assign')
@login_required
def assign_project_professional(organization_id, record_id):
    guard = workspace_account_error()
    if guard:
        return guard
    if g.current_user['role'] not in {'Homeowner', 'Contractor', 'Engineer'}:
        return jsonify(error='Only homeowners, contractors, and engineers can assign project professionals.'), 403
    data = request.get_json(silent=True) or {}
    try:
        assignee_user_id = int(data.get('assignee_user_id'))
    except (TypeError, ValueError):
        return jsonify(error='A valid assignee account ID is required.'), 400
    message = str(data.get('message', '')).strip()[:500]
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        if membership['role'] not in {'org_owner', 'org_admin', 'editor'}:
            return jsonify(error='You cannot assign people in this workspace.'), 403
        project = db.execute("""SELECT id, title FROM workspace_records
                                WHERE id=? AND organization_id=? AND record_type='project'""",
                             (record_id, organization_id)).fetchone()
        if not project:
            return jsonify(error='Project not found in this workspace.'), 404
        assignee = db.execute("""SELECT id, name, role FROM users
                                 WHERE id=? AND status='approved'""", (assignee_user_id,)).fetchone()
        if not assignee or assignee['role'] not in {'Worker', 'Engineer', 'Supplier'}:
            return jsonify(error='Choose an approved Worker, Engineer, or Supplier account.'), 404
        if assignee_user_id == g.current_user['id']:
            return jsonify(error='You cannot assign yourself to your own project.'), 400
        try:
            cur = db.execute("""INSERT INTO project_assignments
                                (organization_id, project_record_id, assignee_user_id, assigned_by,
                                 status, message, created_at, updated_at)
                                VALUES(?,?,?,?,?,?,?,?) RETURNING id""",
                             (organization_id, record_id, assignee_user_id, g.current_user['id'],
                              'pending', message, now(), now()))
        except DB_INTEGRITY_ERRORS:
            return jsonify(error='This person has already been invited to this project.'), 409
        assignment_id = cur.fetchone()['id']
        create_user_notification(db, assignee_user_id, 'New project assignment',
                                 g.current_user['name'] + ' invited you to: ' + project['title'] +
                                 ((' — ' + message) if message else ''),
                                 'assignment', '/')
    return jsonify(ok=True, assignment_id=assignment_id, status='pending',
                   message='Assignment invitation created and an in-app notification was added.'), 201


def validate_workspace_operation_payload(record_type, payload):
    """Validate core fields for first-party project-operation records."""
    def valid_date(value):
        if not isinstance(value, str) or not value:
            return False
        try:
            datetime.strptime(value, '%Y-%m-%d')
            return True
        except (TypeError, ValueError):
            return False

    if record_type == 'project':
        budget = payload.get('budget_estimate')
        if budget is not None and (isinstance(budget, bool) or not isinstance(budget, (int, float)) or not 0 < budget < 1_000_000_000_000):
            return 'budget_estimate must be a positive number below 1,000,000,000,000.'
    elif record_type in {'task', 'milestone'}:
        if payload.get('due_date') not in (None, '') and not valid_date(payload.get('due_date')):
            return 'due_date must use YYYY-MM-DD format.'
        if payload.get('priority', 'Medium') not in {'Low', 'Medium', 'High', 'Critical'}:
            return 'priority must be Low, Medium, High, or Critical.'
        if payload.get('status', 'Not started') not in {'Not started', 'In progress', 'In Progress', 'Blocked', 'Completed', 'Pending'}:
            return 'Unsupported task status.'
        progress = payload.get('progress', 0)
        if isinstance(progress, bool) or not isinstance(progress, (int, float)) or not 0 <= progress <= 100:
            return 'progress must be a number between 0 and 100.'
        assignee = payload.get('assignee', '')
        if not isinstance(assignee, str) or len(assignee) > 120:
            return 'assignee must be text no longer than 120 characters.'
    elif record_type == 'site_log':
        if not valid_date(payload.get('report_date')):
            return 'report_date must use YYYY-MM-DD format.'
        work = payload.get('work_completed')
        if not isinstance(work, str) or not work.strip() or len(work) > 3000:
            return 'work_completed is required and must be no longer than 3000 characters.'
        crew_count = payload.get('crew_count')
        if crew_count is not None and (isinstance(crew_count, bool) or not isinstance(crew_count, int) or not 0 <= crew_count <= 10000):
            return 'crew_count must be a whole number between 0 and 10000.'
        for key in ('delays', 'materials_used', 'issues'):
            if key in payload and (not isinstance(payload[key], str) or len(payload[key]) > 1500):
                return key + ' must be text no longer than 1500 characters.'
    elif record_type == 'expense':
        amount = payload.get('amount')
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not 0 < amount < 1_000_000_000_000:
            return 'amount must be a positive number below 1,000,000,000,000.'
        if not valid_date(payload.get('expense_date')):
            return 'expense_date must use YYYY-MM-DD format.'
        project_id = payload.get('project_record_id')
        if project_id is not None and (isinstance(project_id, bool) or not isinstance(project_id, int) or project_id <= 0):
            return 'project_record_id must be a positive integer.'
        for key, limit in (('category', 80), ('vendor', 200)):
            if key in payload and (not isinstance(payload[key], str) or len(payload[key]) > limit):
                return key + ' must be text no longer than ' + str(limit) + ' characters.'
    return None


@app.post('/api/organizations/<int:organization_id>/records')
@login_required
def create_workspace_record(organization_id):
    guard = workspace_account_error()
    if guard:
        return guard
    data = request.get_json(silent=True) or {}
    record_type = str(data.get('record_type', '')).strip().lower()
    title = str(data.get('title', '')).strip()
    payload = data.get('payload', {})
    if record_type not in {'project', 'issue', 'document', 'worker', 'surplus', 'work_offer', 'procurement', 'task', 'milestone', 'site_log', 'expense'}:
        return jsonify(error='Unsupported record_type.'), 400
    title = title.strip()
    if not title or len(title) > 200 or not isinstance(payload, dict):
        return jsonify(error='A title of 1 to 200 characters and a JSON object payload are required.'), 400
    if len(json.dumps(payload, ensure_ascii=False)) > 100_000:
        return jsonify(error='Payload must be no larger than 100 KB.'), 400
    payload_error = validate_workspace_operation_payload(record_type, payload)
    if payload_error:
        return jsonify(error=payload_error), 400
    stamp = now()
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        if membership['role'] not in {'org_owner', 'org_admin', 'editor'}:
            return jsonify(error='This workspace role is read-only. Ask the owner to grant Editor access.'), 403
        if record_type == 'expense' and payload.get('project_record_id') is not None:
            linked_project = db.execute("SELECT id FROM workspace_records WHERE id=? AND organization_id=? AND record_type='project'", (payload['project_record_id'], organization_id)).fetchone()
            if not linked_project:
                return jsonify(error='The linked project must belong to this workspace.'), 400
        cur = db.execute('''INSERT INTO workspace_records
                            (organization_id,record_type,title,payload,created_by,created_at,updated_at)
                            VALUES(?,?,?,?,?,?,?) RETURNING id''',
                         (organization_id, record_type, title, json.dumps(payload, ensure_ascii=False),
                          g.current_user['id'], stamp, stamp))
        record_id = cur.fetchone()['id']
    return jsonify(ok=True, id=record_id, organization_id=organization_id), 201


def workspace_record_json(row):
    item = dict(row)
    item['payload'] = json.loads(item['payload'])
    return item


@app.put('/api/organizations/<int:organization_id>/records/<int:record_id>')
@login_required
def update_workspace_record(organization_id, record_id):
    guard = workspace_account_error()
    if guard:
        return guard
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Expected a JSON object.'), 400
    title = data.get('title')
    payload = data.get('payload')
    if not isinstance(title, str) or not title.strip() or len(title.strip()) > 200:
        return jsonify(error='A title of 1 to 200 characters is required.'), 400
    if not isinstance(payload, dict) or len(json.dumps(payload, ensure_ascii=False)) > 100_000:
        return jsonify(error='Payload must be a JSON object no larger than 100 KB.'), 400
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        if membership['role'] not in {'org_owner', 'org_admin', 'editor'}:
            return jsonify(error='This workspace role is read-only. Ask the owner to grant Editor access.'), 403
        existing = db.execute('SELECT record_type FROM workspace_records WHERE id=? AND organization_id=?', (record_id, organization_id)).fetchone()
        if not existing:
            return jsonify(error='Workspace record not found.'), 404
        payload_error = validate_workspace_operation_payload(existing['record_type'], payload)
        if payload_error:
            return jsonify(error=payload_error), 400
        if existing['record_type'] == 'expense' and payload.get('project_record_id') is not None:
            linked_project = db.execute("SELECT id FROM workspace_records WHERE id=? AND organization_id=? AND record_type='project'", (payload['project_record_id'], organization_id)).fetchone()
            if not linked_project:
                return jsonify(error='The linked project must belong to this workspace.'), 400
        cur = db.execute('''UPDATE workspace_records SET title=?, payload=?, updated_at=?
                            WHERE id=? AND organization_id=?''',
                         (title.strip(), json.dumps(payload, ensure_ascii=False), now(), record_id, organization_id))
        if cur.rowcount != 1:
            return jsonify(error='Workspace record not found.'), 404
        row = db.execute('''SELECT id,organization_id,record_type,title,payload,created_by,created_at,updated_at
                            FROM workspace_records WHERE id=? AND organization_id=?''',
                         (record_id, organization_id)).fetchone()
    return jsonify(ok=True, item=workspace_record_json(row))


@app.delete('/api/organizations/<int:organization_id>/records/<int:record_id>')
@login_required
def delete_workspace_record(organization_id, record_id):
    guard = workspace_account_error()
    if guard:
        return guard
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership:
            return jsonify(error='You do not have access to this organization.'), 403
        if not can_manage_workspace(membership['role']):
            return jsonify(error='Only workspace owners or admins can delete records.'), 403
        cur = db.execute('DELETE FROM workspace_records WHERE id=? AND organization_id=?',
                         (record_id, organization_id))
        if cur.rowcount != 1:
            return jsonify(error='Workspace record not found.'), 404
    return jsonify(ok=True, deleted_id=record_id)


@app.delete('/api/organizations/<int:organization_id>/members/<int:user_id>')
@login_required
def remove_organization_member(organization_id, user_id):
    guard = workspace_account_error()
    if guard:
        return guard
    with connect_db() as db:
        membership = organization_membership(db, organization_id, g.current_user['id'])
        if not membership or not can_manage_workspace(membership['role']):
            return jsonify(error='Organization owner or admin access is required.'), 403
        target = db.execute('''SELECT role FROM organization_members
                               WHERE organization_id=? AND user_id=? AND status='active' ''',
                            (organization_id, user_id)).fetchone()
        if not target:
            return jsonify(error='Active member not found.'), 404
        if target['role'] == 'org_owner':
            return jsonify(error='The workspace owner cannot be removed. Transfer ownership first.'), 400
        if target['role'] == 'org_admin' and membership['role'] != 'org_owner':
            return jsonify(error='Only the workspace owner can remove a workspace admin.'), 403
        if user_id == g.current_user['id']:
            return jsonify(error='You cannot remove yourself from this workspace here.'), 400
        db.execute('UPDATE organization_members SET status=\'removed\' WHERE organization_id=? AND user_id=?',
                   (organization_id, user_id))
    return jsonify(ok=True, removed_user_id=user_id)



def create_user_notification(db, user_id, title, body, kind='general', link=''):
    if not user_id:
        return
    db.execute(
        'INSERT INTO notifications(user_id,title,body,kind,link,is_read,created_at) VALUES(?,?,?,?,?,?,?)',
        (user_id, str(title)[:120], str(body)[:500], str(kind)[:40], str(link)[:300], False, now())
    )


@app.put('/api/professional-profiles/me')
@login_required
def update_my_professional_profile():
    if g.current_user['role'] not in {'Engineer', 'Supplier'}:
        return jsonify(error='Only Engineer and Supplier accounts can edit a professional profile.'), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Expected a JSON object.'), 400
    city = str(data.get('city', '')).strip()[:100]
    specialty = str(data.get('specialty', '')).strip()[:120]
    bio = str(data.get('bio', '')).strip()[:1000]
    rate = str(data.get('rate', 'Contact for rates')).strip()[:80] or 'Contact for rates'
    try:
        experience = int(data.get('experience', 0))
    except (TypeError, ValueError):
        return jsonify(error='Experience must be a whole number.'), 400
    if not city or experience < 0 or experience > 70:
        return jsonify(error='Enter a city and experience between 0 and 70 years.'), 400
    with connect_db() as db:
        cur = db.execute(
            '''UPDATE professional_profiles SET city=?,specialty=?,experience=?,rate=?,bio=?,updated_at=?
               WHERE user_id=?''',
            (city, specialty, experience, rate, bio, now(), g.current_user['id'])
        )
        if cur.rowcount != 1:
            return jsonify(error='Professional profile was not found.'), 404
    return jsonify(ok=True, message='Professional profile updated.')


@app.get('/api/notifications')
@login_required
def list_my_notifications():
    with connect_db() as db:
        rows = db.execute(
            '''SELECT id,title,body,kind,link,is_read,created_at FROM notifications
               WHERE user_id=? ORDER BY id DESC LIMIT 100''',
            (g.current_user['id'],)
        ).fetchall()
        unread = db.execute(
            'SELECT COUNT(*) AS n FROM notifications WHERE user_id=? AND is_read=FALSE',
            (g.current_user['id'],)
        ).fetchone()['n']
    items = []
    for row in rows:
        item = dict(row)
        item['is_read'] = bool(item['is_read'])
        items.append(item)
    return jsonify(items=items, unread_count=unread)


@app.patch('/api/notifications/<int:notification_id>/read')
@login_required
def mark_notification_read(notification_id):
    with connect_db() as db:
        cur = db.execute(
            'UPDATE notifications SET is_read=TRUE WHERE id=? AND user_id=?',
            (notification_id, g.current_user['id'])
        )
    if cur.rowcount != 1:
        return jsonify(error='Notification not found.'), 404
    return jsonify(ok=True)


@app.post('/api/professional-profiles/<int:professional_user_id>/reviews')
@login_required
def create_professional_review(professional_user_id):
    if g.current_user['role'] not in {'Homeowner', 'Contractor'}:
        return jsonify(error='Only Homeowner and Contractor accounts can review professionals.'), 403
    data = request.get_json(silent=True) or {}
    try:
        rating = int(data.get('rating', 0))
    except (TypeError, ValueError):
        return jsonify(error='Rating must be a whole number from 1 to 5.'), 400
    comment = str(data.get('comment', '')).strip()[:1000]
    try:
        project_id = int(data.get('project_id', 0))
    except (TypeError, ValueError):
        project_id = 0
    if rating not in range(1, 6) or not comment or not project_id:
        return jsonify(error='A rating, comment and completed project are required.'), 400
    with connect_db() as db:
        professional = db.execute(
            "SELECT id FROM users WHERE id=? AND role IN ('Engineer','Supplier') AND status='approved'",
            (professional_user_id,)
        ).fetchone()
        project = db.execute(
            "SELECT id,organization_id,payload FROM workspace_records WHERE id=? AND record_type='project'",
            (project_id,)
        ).fetchone()
        if not professional or not project:
            return jsonify(error='Professional or project not found.'), 404
        membership = organization_membership(db, project['organization_id'], g.current_user['id'])
        payload = json.loads(project['payload'])
        assigned = payload.get('professional_user_ids', [])
        if (not membership or not isinstance(assigned, list)
                or professional_user_id not in [int(value) for value in assigned if str(value).isdigit()]
                or str(payload.get('status', '')).lower() != 'completed'):
            return jsonify(error='Reviews require membership in a workspace with a completed project that records this professional as assigned.'), 403
        try:
            db.execute(
                '''INSERT INTO professional_reviews
                   (professional_user_id,reviewer_user_id,project_record_id,rating,comment,status,created_at)
                   VALUES(?,?,?,?,?,'pending',?)''',
                (professional_user_id, g.current_user['id'], project_id, rating, comment, now())
            )
        except DB_INTEGRITY_ERRORS:
            return jsonify(error='You have already submitted a review for this professional and project.'), 409
        create_user_notification(db, professional_user_id, 'New review submitted',
                                 'A project review is awaiting moderation.', 'review', '/')
    return jsonify(ok=True, message='Review submitted for Admin moderation.'), 201


@app.get('/api/professional-profiles/<int:professional_user_id>/reviews')
@login_required
def list_professional_reviews(professional_user_id):
    with connect_db() as db:
        rows = db.execute(
            '''SELECT r.id,r.rating,r.comment,r.created_at,u.name AS reviewer_name
               FROM professional_reviews r JOIN users u ON u.id=r.reviewer_user_id
               WHERE r.professional_user_id=? AND r.status='approved'
               ORDER BY r.id DESC LIMIT 100''',
            (professional_user_id,)
        ).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.post('/api/admin/reviews/<int:review_id>/approve')
@login_required
def approve_professional_review(review_id):
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        cur = db.execute(
            "UPDATE professional_reviews SET status='approved' WHERE id=? AND status='pending'",
            (review_id,)
        )
        if cur.rowcount != 1:
            return jsonify(error='Pending review not found.'), 404
        row = db.execute(
            'SELECT professional_user_id,reviewer_user_id FROM professional_reviews WHERE id=?',
            (review_id,)
        ).fetchone()
        db.execute(
            'INSERT INTO admin_audit_log(admin_user_id,action,target_type,target_id,details,created_at) VALUES(?,?,?,?,?,?)',
            (g.current_user['id'], 'approve_review', 'professional_review', review_id, '', now())
        )
        create_user_notification(db, row['reviewer_user_id'], 'Review approved',
                                 'Your professional review is now published.', 'review', '/')
    return jsonify(ok=True)


@app.get('/api/admin/pending-reviews')
@login_required
def list_pending_professional_reviews():
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        rows = db.execute(
            '''SELECT r.id,r.rating,r.comment,r.created_at,p.name AS professional_name,
                      u.name AS reviewer_name,w.title AS project_title
               FROM professional_reviews r
               JOIN users p ON p.id=r.professional_user_id
               JOIN users u ON u.id=r.reviewer_user_id
               JOIN workspace_records w ON w.id=r.project_record_id
               WHERE r.status='pending' ORDER BY r.id'''
        ).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.post('/api/admin/users/<int:user_id>/verify')
@login_required
def verify_professional_user(user_id):
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        cur = db.execute(
            '''UPDATE professional_profiles SET verified=TRUE,updated_at=?
               WHERE user_id=? AND EXISTS(
                 SELECT 1 FROM users WHERE users.id=professional_profiles.user_id
                 AND users.status='approved' AND users.role IN ('Engineer','Supplier'))''',
            (now(), user_id)
        )
        if cur.rowcount != 1:
            return jsonify(error='Approved Engineer or Supplier profile not found.'), 404
        db.execute(
            'INSERT INTO admin_audit_log(admin_user_id,action,target_type,target_id,details,created_at) VALUES(?,?,?,?,?,?)',
            (g.current_user['id'], 'verify_professional', 'user', user_id, 'Admin verification', now())
        )
        create_user_notification(db, user_id, 'Professional profile verified',
                                 'Admin has verified your BUILDConnect professional profile.', 'verification', '/')
    return jsonify(ok=True, message='Professional profile verified.')


@app.get('/api/dashboard/summary')
@login_required
def dashboard_summary():
    user = g.current_user
    summary = {'role': user['role']}
    with connect_db() as db:
        if user['role'] == 'Admin':
            summary.update(
                pending_users=db.execute("SELECT COUNT(*) AS n FROM users WHERE status='pending'").fetchone()['n'],
                pending_reviews=db.execute("SELECT COUNT(*) AS n FROM professional_reviews WHERE status='pending'").fetchone()['n'],
                total_users=db.execute("SELECT COUNT(*) AS n FROM users").fetchone()['n']
            )
        elif user['role'] == 'Worker':
            summary.update(
                applications=db.execute('SELECT COUNT(*) AS n FROM project_applications WHERE worker_id=?', (user['id'],)).fetchone()['n'],
                available_projects=db.execute("SELECT COUNT(*) AS n FROM workspace_records WHERE record_type='project'").fetchone()['n']
            )
        else:
            summary.update(
                organizations=db.execute("SELECT COUNT(*) AS n FROM organization_members WHERE user_id=? AND status='active'", (user['id'],)).fetchone()['n'],
                notifications=db.execute("SELECT COUNT(*) AS n FROM notifications WHERE user_id=? AND is_read=FALSE", (user['id'],)).fetchone()['n']
            )
    return jsonify(summary=summary)


@app.get('/sitemap.xml')
def sitemap():
    # Only list public, indexable pages. Private API endpoints are intentionally excluded.
    base_url = 'https://buildconnect-4pi1.onrender.com'
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f'<url><loc>{base_url}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>'
        '</urlset>'
    )
    from flask import Response
    return Response(xml, mimetype='application/xml')


@app.get('/robots.txt')
def robots_txt():
    # Keep the deployed policy explicit; do not depend on a copied/static file.
    policy = (
        "User-agent: Googlebot\n"
        "Allow: /\n"
        "Disallow: /api/\n\n"
        "User-agent: Google-InspectionTool\n"
        "Allow: /\n"
        "Disallow: /api/\n\n"
        "User-agent: Googlebot-Image\n"
        "Allow: /\n"
        "Disallow: /api/\n\n"
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /api/\n\n"
        "Sitemap: https://buildconnect-4pi1.onrender.com/sitemap.xml\n"
    )
    response = Response(policy, mimetype='text/plain')
    response.headers['Cache-Control'] = 'no-store, no-cache, max-age=0, must-revalidate'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response
@app.get('/api/health')
def health():
    try:
        with connect_db() as db:
            db.execute('SELECT 1').fetchone()
        return jsonify(status='ok', service='BUILDConnect API',
                       database='postgresql' if USE_POSTGRES else 'sqlite', timestamp=now())
    except Exception:
        app.logger.exception('Health check database failure')
        return jsonify(status='error', database='postgresql' if USE_POSTGRES else 'sqlite'), 503


@app.get('/api/state')
@login_required
def get_state():
    with connect_db() as db:
        row = db.execute('SELECT payload, updated_at FROM app_state WHERE id=1').fetchone()
    if not row:
        return jsonify(initialized=False)
    data = json.loads(row['payload'])
    data.update(initialized=True, updated_at=row['updated_at'])
    return jsonify(data)


@app.put('/api/state')
@login_required
def put_state():
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Only Admins can modify shared application data.'), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Expected a JSON object.'), 400
    allowed = ('projects', 'workers', 'surplus', 'issues')
    payload = {}
    for key in allowed:
        value = data.get(key, [])
        if not isinstance(value, list):
            return jsonify(error=f'{key} must be a list.'), 400
        payload[key] = value
    stamp = now()
    with connect_db() as db:
        db.execute('''INSERT INTO app_state(id,payload,updated_at) VALUES(1,?,?)
                      ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at''',
                   (json.dumps(payload, ensure_ascii=False), stamp))
        db.execute('INSERT INTO api_events(event,payload,created_at) VALUES(?,?,?)',
                   ('state_saved', json.dumps({'counts': {k: len(v) for k,v in payload.items()}}), stamp))
    return jsonify(ok=True, updated_at=stamp, counts={k: len(v) for k,v in payload.items()})


@app.post('/api/requests')
@login_required
def create_request():
    data = request.get_json(silent=True) or {}
    kind = str(data.get('kind', '')).strip()[:80]
    target = str(data.get('target', '')).strip()[:160]
    details = data.get('details', {})
    if not kind or not target:
        return jsonify(error='kind and target are required.'), 400
    if not isinstance(details, dict):
        return jsonify(error='details must be an object.'), 400
    stamp = now()
    with connect_db() as db:
        cur = db.execute('INSERT INTO requests(kind,target,details,created_at) VALUES(?,?,?,?) RETURNING id',
                         (kind, target, json.dumps(details, ensure_ascii=False), stamp))
        request_id = cur.fetchone()['id']
    return jsonify(ok=True, id=request_id, message='Request saved. No SMS, phone call, or external message was sent.'), 201


@app.get('/api/requests')
@login_required
def list_requests():
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        rows = db.execute('SELECT id,kind,target,details,created_at FROM requests ORDER BY id DESC LIMIT 100').fetchall()
    return jsonify(items=[{**dict(r), 'details': json.loads(r['details'])} for r in rows])


@app.get('/api/events')
@login_required
def list_events():
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        rows = db.execute('SELECT id,event,payload,created_at FROM api_events ORDER BY id DESC LIMIT 50').fetchall()
    return jsonify(items=[{**dict(r), 'payload': json.loads(r['payload'])} for r in rows])


SITE_ISSUE_ROLES = {'Homeowner', 'Contractor', 'Engineer'}


@app.get('/api/my/site-issues')
@login_required
def list_my_site_issues():
    if g.current_user['role'] not in SITE_ISSUE_ROLES:
        return jsonify(error='Site issue reports are available to Homeowner, Contractor, and Engineer accounts.'), 403
    with connect_db() as db:
        rows = db.execute('''SELECT id,title,description,category,site_location,priority,status,created_at,updated_at
                             FROM site_issues WHERE user_id=? ORDER BY id DESC LIMIT 100''',
                          (g.current_user['id'],)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.post('/api/my/site-issues')
@login_required
def create_my_site_issue():
    if g.current_user['role'] not in SITE_ISSUE_ROLES:
        return jsonify(error='Site issue reports are available to Homeowner, Contractor, and Engineer accounts.'), 403
    data = request.get_json(silent=True) or {}
    title = str(data.get('title', '')).strip()[:150]
    description = str(data.get('description', '')).strip()[:2000]
    category = str(data.get('category', 'Other')).strip()[:60]
    site_location = str(data.get('site_location', '')).strip()[:160]
    priority = str(data.get('priority', 'Medium')).strip().title()
    allowed_priorities = {'Low', 'Medium', 'High'}
    allowed_categories = {'Cracks', 'Water seepage', 'Workmanship', 'Electrical / plumbing', 'Safety concern', 'Other'}
    if not title:
        return jsonify(error='Enter a short title for the site issue.'), 400
    if priority not in allowed_priorities:
        return jsonify(error='Choose Low, Medium, or High priority.'), 400
    if category not in allowed_categories:
        return jsonify(error='Choose a valid issue category.'), 400
    stamp = now()
    with connect_db() as db:
        cur = db.execute('''INSERT INTO site_issues
                            (user_id,title,description,category,site_location,priority,status,created_at,updated_at)
                            VALUES(?,?,?,?,?,?,'reported',?,?) RETURNING id''',
                         (g.current_user['id'], title, description, category, site_location, priority, stamp, stamp))
        issue_id = cur.fetchone()['id']
        message = f'{g.current_user["name"]} reported a {priority.lower()} priority site issue: {title}. Category: {category}. Location: {site_location or "Not provided"}.'
        admins = db.execute("SELECT id FROM users WHERE role='Admin' AND status='approved'").fetchall()
        for admin in admins:
            create_user_notification(db, admin['id'], 'New site issue report', message,
                                     kind='site_issue_report', link='/sentinel')
        db.execute('INSERT INTO api_events(event,payload,created_at) VALUES(?,?,?)',
                   ('site_issue_reported', json.dumps({'issue_id': issue_id, 'user_id': g.current_user['id']}), stamp))
        row = db.execute('''SELECT id,title,description,category,site_location,priority,status,created_at,updated_at
                            FROM site_issues WHERE id=? AND user_id=?''',
                         (issue_id, g.current_user['id'])).fetchone()
    return jsonify(ok=True, item=dict(row), message='Site issue saved. The Admin team has been notified in BUILDConnect.'), 201


@app.get('/api/admin/site-issues')
@login_required
def list_admin_site_issues():
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        rows = db.execute('''SELECT i.id,i.user_id,i.title,i.description,i.category,i.site_location,
                                    i.priority,i.status,i.created_at,i.updated_at,u.name AS reporter_name
                             FROM site_issues i JOIN users u ON u.id=i.user_id
                             ORDER BY i.id DESC LIMIT 200''').fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.patch('/api/admin/site-issues/<int:issue_id>')
@login_required
def update_admin_site_issue(issue_id):
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    data = request.get_json(silent=True) or {}
    status = str(data.get('status', '')).strip().lower()
    allowed_statuses = {'reviewing', 'resolved', 'rejected'}
    if status not in allowed_statuses:
        return jsonify(error='Choose reviewing, resolved, or rejected.'), 400
    stamp = now()
    with connect_db() as db:
        issue = db.execute('SELECT id,user_id,title FROM site_issues WHERE id=?', (issue_id,)).fetchone()
        if not issue:
            return jsonify(error='Site issue report was not found.'), 404
        db.execute('UPDATE site_issues SET status=?,updated_at=? WHERE id=?',
                   (status, stamp, issue_id))
        create_user_notification(db, issue['user_id'], 'Site issue update',
                                 f'Your report "{issue["title"]}" is now marked {status}.',
                                 kind='site_issue_update', link='/sentinel')
        db.execute('INSERT INTO api_events(event,payload,created_at) VALUES(?,?,?)',
                   ('site_issue_status_updated', json.dumps({'issue_id': issue_id, 'admin_user_id': g.current_user['id'], 'status': status}), stamp))
    return jsonify(ok=True, status=status, message='Site issue status updated and the reporter has been notified.')




def normalize_phone(phone):
    'Return an E.164-like phone string; callers should store country code, e.g. +91...'
    value = re.sub(r"[\s()\-]", "", str(phone or ""))
    if not re.fullmatch(r"\+[1-9]\d{7,14}", value):
        raise ValueError("Enter a phone number with country code, e.g. +919876543210.")
    return value


# Work offers are delivered through the database-backed in-app notification system.

@app.post('/api/work-offers')
@login_required
def create_work_offer():
    sender_role = str(g.current_user.get('role') or '').strip().casefold()
    if sender_role not in {'homeowner', 'engineer', 'contractor', 'supplier'}:
        return jsonify(error='Work offers can be sent by approved Homeowner, Engineer, Contractor, or Supplier accounts. Worker accounts can receive and respond to offers.'), 403
    data = request.get_json(silent=True) or {}
    worker_id = str(data.get('workerId', '')).strip()
    offer = data.get('offer') or {}
    if not worker_id or not isinstance(offer, dict):
        return jsonify(error='workerId and offer object are required.'), 400
    job_title = str(offer.get('jobTitle', '')).strip()[:120]
    city = str(offer.get('city', '')).strip()[:100]
    wage = str(offer.get('wage', '')).strip()[:40]
    if not job_title or not city or not wage:
        return jsonify(error='Work title, city and wage are required.'), 400
    try:
        if worker_id.startswith('account-'):
            worker_user_id = int(worker_id.removeprefix('account-'))
        elif worker_id.startswith('profile-'):
            profile_id = int(worker_id.removeprefix('profile-'))
            with connect_db() as db:
                linked = db.execute('''SELECT u.id FROM worker_profile_links l
                                       JOIN users u ON u.id=l.user_id
                                       WHERE l.profile_id=? AND u.role='Worker' AND u.status='approved'
                                       UNION
                                       SELECT u.id FROM users u JOIN worker_profiles wp ON wp.phone=u.phone
                                       WHERE wp.id=? AND u.role='Worker' AND u.status='approved'
                                       LIMIT 1''', (profile_id, profile_id)).fetchone()
            if not linked:
                return jsonify(error='This profile is not linked to an approved Worker login.'), 400
            worker_user_id = linked['id']
        else:
            return jsonify(error='Refresh the directory and select a registered Worker account.'), 400
    except ValueError:
        return jsonify(error='Invalid worker account reference.'), 400
    stamp = now()
    with connect_db() as db:
        worker = db.execute("SELECT id,name FROM users WHERE id=? AND role='Worker' AND status='approved'",
                            (worker_user_id,)).fetchone()
        if not worker:
            return jsonify(error='Worker account was not found or is not approved.'), 404
        cur = db.execute('''INSERT INTO direct_work_offers
                            (sender_user_id,worker_user_id,job_title,city,wage,status,response_note,created_at,updated_at)
                            VALUES(?,?,?,?,?,'pending','',?,?) RETURNING id''',
                         (g.current_user['id'], worker_user_id, job_title, city, wage, stamp, stamp))
        offer_record_id = cur.fetchone()['id']
        body = f'Offer #{offer_record_id} from {g.current_user["name"]}: {job_title}. Location: {city}. Daily wage: ₹{wage}. Open Worker Portal > Work Offers to accept or decline.'
        create_user_notification(
            db, worker_user_id, 'New work offer', body,
            kind='work_offer', link=f'/worker/offers/{offer_record_id}'
        )
        db.execute('INSERT INTO api_events(event,payload,created_at) VALUES(?,?,?)',
                   ('work_offer_in_app', json.dumps({'offer_id': offer_record_id, 'worker_user_id': worker_user_id, 'sender_user_id': g.current_user['id']}), stamp))
    return jsonify(ok=True, status='created', offer_id=offer_record_id,
                   message='Work offer saved to the worker BUILDConnect notification inbox.'), 201


@app.get('/api/my/work-offers')
@login_required
def list_my_direct_work_offers():
    if g.current_user['role'] != 'Worker':
        return jsonify(error='Worker access required.'), 403
    with connect_db() as db:
        rows = db.execute('''SELECT o.id,o.job_title,o.city,o.wage,o.status,o.response_note,o.created_at,o.updated_at,
                                    u.name AS sender_name,u.role AS sender_role
                             FROM direct_work_offers o JOIN users u ON u.id=o.sender_user_id
                             WHERE o.worker_user_id=? ORDER BY o.id DESC LIMIT 100''',
                          (g.current_user['id'],)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.patch('/api/my/work-offers/<int:offer_id>')
@login_required
def respond_to_direct_work_offer(offer_id):
    if str(g.current_user.get('role') or '').strip().casefold() != 'worker':
        return jsonify(error='Worker access required.'), 403
    data = request.get_json(silent=True) or {}
    status = str(data.get('status', '')).strip().lower()
    if status not in {'accepted', 'declined'}:
        return jsonify(error='Choose accepted or declined.'), 400
    response_note = str(data.get('response_note', '')).strip()[:300]
    stamp = now()
    with connect_db() as db:
        offer = db.execute('''SELECT o.id,o.sender_user_id,o.worker_user_id,o.job_title,o.city,o.wage,o.status,
                                     u.name AS sender_name
                              FROM direct_work_offers o JOIN users u ON u.id=o.sender_user_id
                              WHERE o.id=? AND o.worker_user_id=?''',
                           (offer_id, g.current_user['id'])).fetchone()
        if not offer:
            return jsonify(error='Work offer not found.'), 404
        if offer['status'] != 'pending':
            return jsonify(error='You have already responded to this offer.'), 409
        updated = db.execute('''UPDATE direct_work_offers SET status=?,response_note=?,updated_at=?
                                WHERE id=? AND worker_user_id=? AND status='pending' ''',
                             (status, response_note, stamp, offer_id, g.current_user['id']))
        if updated.rowcount != 1:
            return jsonify(error='This offer has already been answered. Refresh your offers to see the latest status.'), 409
        message = f'{g.current_user["name"]} {status} your offer #{offer_id}: {offer["job_title"]} in {offer["city"]} (₹{offer["wage"]}/day).'
        if status == 'accepted':
            worker_contact = db.execute('SELECT phone FROM users WHERE id=?', (g.current_user['id'],)).fetchone()
            if worker_contact and worker_contact['phone']:
                message += ' Worker phone: ' + worker_contact['phone']
        if response_note:
            message += f' Worker note: {response_note}'
        create_user_notification(db, offer['sender_user_id'], 'Worker ' + status + ' your offer', message,
                                 kind='work_offer_response', link='/offers')
        db.execute('INSERT INTO api_events(event,payload,created_at) VALUES(?,?,?)',
                   ('work_offer_response', json.dumps({'offer_id': offer_id, 'worker_user_id': g.current_user['id'],
                                                        'sender_user_id': offer['sender_user_id'], 'status': status}), stamp))
    return jsonify(ok=True, status=status, message='Your response has been sent to ' + offer['sender_name'] + '.')


@app.get('/api/my/sent-work-offers')
@login_required
def list_my_sent_work_offers():
    sender_role = str(g.current_user.get('role') or '').strip().casefold()
    if sender_role not in {'homeowner', 'engineer', 'contractor', 'supplier'}:
        return jsonify(error='Only Homeowner, Engineer, Contractor, or Supplier accounts can view sent work offers.'), 403
    with connect_db() as db:
        rows = db.execute('''SELECT o.id,o.job_title,o.city,o.wage,o.status,o.response_note,o.created_at,o.updated_at,
                                    w.name AS worker_name,
                                    CASE WHEN o.status='accepted' THEN w.phone ELSE NULL END AS worker_phone,
                                    CASE WHEN o.status='accepted' THEN wp.trade ELSE NULL END AS worker_trade,
                                    CASE WHEN o.status='accepted' THEN wp.skills ELSE NULL END AS worker_skills,
                                    CASE WHEN o.status='accepted' THEN wp.exp ELSE NULL END AS worker_experience,
                                    CASE WHEN o.status='accepted' THEN wp.city ELSE NULL END AS worker_city,
                                    CASE WHEN o.status='accepted' THEN wp.availability ELSE NULL END AS worker_availability
                             FROM direct_work_offers o JOIN users w ON w.id=o.worker_user_id
                             LEFT JOIN worker_profile_links wpl ON wpl.user_id=w.id
                             LEFT JOIN worker_profiles wp ON wp.id=wpl.profile_id
                             WHERE o.sender_user_id=? ORDER BY o.id DESC LIMIT 100''',
                          (g.current_user['id'],)).fetchall()
    return jsonify(items=[dict(row) for row in rows])


@app.get('/api/work-offers')
@login_required
def list_work_offers():
    if g.current_user['role'] != 'Admin':
        return jsonify(error='Admin access required.'), 403
    with connect_db() as db:
        rows = db.execute('''SELECT id,worker_name,channel,job_title,city,wage,status,provider_sid,error,created_at
                             FROM work_offers ORDER BY id DESC LIMIT 100''').fetchall()
    return jsonify(items=[dict(r) for r in rows])

@app.errorhandler(404)
def api_not_found(error):
    if request.path.startswith('/api/'):
        return jsonify(error='API endpoint not found. The deployed application may be out of date.'), 404
    return error


@app.errorhandler(500)
def api_internal_error(error):
    if request.path.startswith('/api/'):
        original = getattr(error, 'original_exception', None)
        failure_type = type(original).__name__ if original is not None else type(error).__name__
        app.logger.exception('Unhandled API error: path=%s type=%s', request.path, failure_type)
        return jsonify(error='API endpoint ' + request.path + ' failed on the server (' + failure_type + '). The full traceback is in the Render application logs.'), 500
    return error


@app.errorhandler(413)
def too_large(_error):
    return jsonify(error='Request too large.'), 413


init_db()

def create_first_admin():
    # Avoid accidentally bootstrapping an Admin into a local SQLite file while
    # the deployed service is using Neon PostgreSQL.
    if not USE_POSTGRES:
        raise SystemExit(
            'Admin bootstrap requires DATABASE_URL to point to the intended PostgreSQL database. '
            'Refusing to create an Admin in local SQLite.'
        )
    with connect_db() as db:
        if db.execute("SELECT 1 FROM users WHERE role='Admin' LIMIT 1").fetchone():
            raise SystemExit('An Admin already exists; refusing to create another bootstrap Admin.')
    name = input('Admin display name: ').strip()[:100]
    email = input('Admin email: ').strip().lower()[:254]
    if not name or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
        raise SystemExit('A name and valid email are required.')
    password = getpass.getpass('Admin password (minimum 14 characters): ')
    confirm = getpass.getpass('Confirm Admin password: ')
    if len(password) < 14 or password != confirm:
        raise SystemExit('Passwords must match and be at least 14 characters.')
    with connect_db() as db:
        try:
            db.execute("INSERT INTO users(name,email,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?)",
                       (name, email, generate_password_hash(password), 'Admin', 'approved', now()))
        except DB_INTEGRITY_ERRORS:
            raise SystemExit('That email already exists; no Admin was created.')
    print('First Admin created successfully.')


if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] == 'create-first-admin':
        create_first_admin()
    elif len(sys.argv) > 1:
        raise SystemExit('Usage: python app.py [create-first-admin]')
    else:
        app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=os.environ.get('FLASK_DEBUG') == '1')
