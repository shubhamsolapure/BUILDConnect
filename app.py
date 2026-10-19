from __future__ import annotations
import json, os, sqlite3, re, sys, getpass
from datetime import datetime, timezone, timedelta
from functools import wraps
from pathlib import Path
from flask import Flask, jsonify, request, send_file, session, g
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent
DATABASE_URL = os.environ.get('DATABASE_URL') or os.environ.get('RENDER_DATABASE_URL')
if DATABASE_URL and DATABASE_URL.startswith('postgres://'):
    DATABASE_URL = 'postgresql://' + DATABASE_URL[len('postgres://'):]
USE_POSTGRES = bool(DATABASE_URL)
DB_PATH = Path(os.environ.get('BUILDCONNECT_DB', BASE_DIR / 'instance' / 'buildconnect.sqlite3'))
if not USE_POSTGRES:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
# Set SECRET_KEY in the hosting environment. The random fallback is for local development only.
app.secret_key = os.environ.get('SECRET_KEY') or os.urandom(32)
app.config.update(
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('SESSION_COOKIE_SECURE', 'true' if os.environ.get('RENDER') else 'false').lower() == 'true',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None
    dict_row = None

DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError,) + ((psycopg.IntegrityError,) if psycopg else ())


class DatabaseConnection:
    """Small adapter so existing parameterized queries work with SQLite and PostgreSQL."""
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
            raise RuntimeError("PostgreSQL is configured but psycopg is not installed. Install requirements.txt.")
        return DatabaseConnection(psycopg.connect(DATABASE_URL, row_factory=dict_row), postgres=True)
    if os.environ.get('RENDER'):
        raise RuntimeError("DATABASE_URL is required on Render; refusing to use temporary SQLite storage.")
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return DatabaseConnection(conn)


def init_db():
    if USE_POSTGRES:
        table_sql = [
            """CREATE TABLE IF NOT EXISTS users (
                id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL, role TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS app_state (
                id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL,
                updated_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS requests (
                id BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL,
                details TEXT NOT NULL, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS api_events (
                id BIGSERIAL PRIMARY KEY, event TEXT NOT NULL, payload TEXT NOT NULL,
                created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS work_offers (
                id BIGSERIAL PRIMARY KEY, worker_name TEXT NOT NULL, phone TEXT NOT NULL,
                channel TEXT NOT NULL, job_title TEXT NOT NULL, city TEXT NOT NULL,
                wage TEXT NOT NULL, status TEXT NOT NULL, provider_sid TEXT, error TEXT,
                created_at TEXT NOT NULL)"""
        ]
    else:
        table_sql = [
            """CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
                role TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS app_state (
                id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL,
                updated_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, target TEXT NOT NULL,
                details TEXT NOT NULL, created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS api_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, payload TEXT NOT NULL,
                created_at TEXT NOT NULL)""",
            """CREATE TABLE IF NOT EXISTS work_offers (
                id INTEGER PRIMARY KEY AUTOINCREMENT, worker_name TEXT NOT NULL, phone TEXT NOT NULL,
                channel TEXT NOT NULL, job_title TEXT NOT NULL, city TEXT NOT NULL, wage TEXT NOT NULL,
                status TEXT NOT NULL, provider_sid TEXT, error TEXT, created_at TEXT NOT NULL)"""
        ]
    with connect_db() as db:
        for statement in table_sql:
            db.execute(statement)
        if USE_POSTGRES:
            columns = {row['column_name'] for row in db.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='users'"
            ).fetchall()}
        else:
            columns = {row['name'] for row in db.execute('PRAGMA table_info(users)').fetchall()}
        if 'status' not in columns:
            db.execute("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'")
        db.execute("UPDATE users SET status='approved' WHERE role='Admin'")

def now():
    return datetime.now(timezone.utc).isoformat()



def safe_user(row):
    return {'id': row['id'], 'name': row['name'], 'email': row['email'], 'role': row['role'], 'status': row['status']}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get('user_id')
        if not user_id:
            return jsonify(error='Authentication required. Please log in.'), 401
        with connect_db() as db:
            user = db.execute('SELECT id,name,email,role,status FROM users WHERE id=?', (user_id,)).fetchone()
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
    email = str(data.get('email', '')).strip().lower()[:254]
    password = data.get('password', '')
    role = str(data.get('role', 'Homeowner')).strip().title()
    allowed_roles = {'Homeowner', 'Engineer', 'Contractor', 'Worker', 'Supplier'}
    if not name or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
        return jsonify(error='Enter your name and a valid email address.'), 400
    if not isinstance(password, str) or len(password) < 10:
        return jsonify(error='Password must be at least 10 characters long.'), 400
    if role not in allowed_roles:
        return jsonify(error='Choose a valid account role.'), 400
    try:
        with connect_db() as db:
            cur = db.execute(
                'INSERT INTO users(name,email,password_hash,role,status,created_at) VALUES(?,?,?,?,?,?) RETURNING id',
                (name, email, generate_password_hash(password), role, 'pending', now())
            )
            user_id = cur.fetchone()['id']
            row = db.execute('SELECT id,name,email,role,status FROM users WHERE id=?', (user_id,)).fetchone()
    except DB_INTEGRITY_ERRORS:
        return jsonify(error='An account with this email already exists. Please log in.'), 409
    return jsonify(message='Registration received. An Admin must approve your account before you can log in.'), 202


@app.post('/api/auth/login')
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get('email', '')).strip().lower()[:254]
    password = data.get('password', '')
    with connect_db() as db:
        row = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
    if not row or not isinstance(password, str) or not check_password_hash(row['password_hash'], password):
        return jsonify(error='Invalid email or password.'), 401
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
        row = db.execute('SELECT id,name,email,role,status FROM users WHERE id=?', (user_id,)).fetchone()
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
    return jsonify(ok=True, message='User approved.')


@app.post('/api/auth/logout')
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get('/')
def index():
    # Serve the React/JSX HTML directly; Jinja would parse JavaScript curly braces.
    return send_file(BASE_DIR / 'templates' / 'index.html')


@app.get('/api/health')
def health():
    try:
        with connect_db() as db:
            db.execute('SELECT 1').fetchone()
        return jsonify(status='ok', service='BUILDConnect API',
                       database=('postgresql' if USE_POSTGRES else 'sqlite'), timestamp=now())
    except Exception:
        app.logger.exception("Database health check failed")
        return jsonify(status='error', service='BUILDConnect API',
                       database=('postgresql' if USE_POSTGRES else 'sqlite'),
                       error='Database connection failed.'), 503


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
    with connect_db() as db:
        rows = db.execute('SELECT id,kind,target,details,created_at FROM requests ORDER BY id DESC LIMIT 100').fetchall()
    return jsonify(items=[{**dict(r), 'details': json.loads(r['details'])} for r in rows])


@app.get('/api/events')
@login_required
def list_events():
    with connect_db() as db:
        rows = db.execute('SELECT id,event,payload,created_at FROM api_events ORDER BY id DESC LIMIT 50').fetchall()
    return jsonify(items=[{**dict(r), 'payload': json.loads(r['payload'])} for r in rows])



def normalize_phone(phone):
    'Return an E.164-like phone string; callers should store country code, e.g. +91...'
    value = re.sub(r"[\s()\-]", "", str(phone or ""))
    if not re.fullmatch(r"\+[1-9]\d{7,14}", value):
        raise ValueError("Enter a phone number with country code, e.g. +919876543210.")
    return value


def send_work_notification(phone, channel, body, template_vars=None):
    'Send via Twilio. Secrets are read only from environment variables.'
    from twilio.rest import Client
    account_sid = os.environ.get('TWILIO_ACCOUNT_SID', '').strip()
    auth_token = os.environ.get('TWILIO_AUTH_TOKEN', '').strip()
    if not account_sid or not auth_token:
        raise RuntimeError('Twilio is not configured yet. Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN.')
    client = Client(account_sid, auth_token)
    if channel == 'whatsapp':
        sender = os.environ.get('TWILIO_WHATSAPP_FROM', '').strip()
        if not sender:
            raise RuntimeError('Set TWILIO_WHATSAPP_FROM to your Twilio WhatsApp sender, e.g. whatsapp:+14155238886.')
        to = 'whatsapp:' + phone
        content_sid = os.environ.get('TWILIO_WHATSAPP_CONTENT_SID', '').strip()
        if content_sid:
            # The approved WhatsApp template must contain placeholders {{1}}, {{2}}, {{3}}.
            return client.messages.create(
                from_=sender, to=to, content_sid=content_sid,
                content_variables=json.dumps(template_vars or {})
            )
        # Free-form WhatsApp text is generally allowed only during the 24-hour user-initiated window.
        return client.messages.create(from_=sender, to=to, body=body)
    sender = os.environ.get('TWILIO_SMS_FROM', '').strip()
    if not sender:
        raise RuntimeError('Set TWILIO_SMS_FROM to your Twilio SMS-enabled phone number.')
    return client.messages.create(from_=sender, to=phone, body=body)


@app.post('/api/work-offers')
@login_required
def create_work_offer():
    if g.current_user['role'] not in {'Homeowner', 'Engineer', 'Contractor'}:
        return jsonify(error='Only homeowners, engineers, or contractors can send work offers.'), 403
    data = request.get_json(silent=True) or {}
    worker_id = str(data.get('workerId', '')).strip()
    offer = data.get('offer') or {}
    if not worker_id or not isinstance(offer, dict):
        return jsonify(error='workerId and offer object are required.'), 400
    # Resolve worker and consent from server-stored state instead of trusting browser-supplied consent.
    with connect_db() as db:
        saved = db.execute('SELECT payload FROM app_state WHERE id=1').fetchone()
    saved_workers = json.loads(saved['payload']).get('workers', []) if saved else []
    worker = next((w for w in saved_workers if str(w.get('id', '')) == worker_id), None)
    if not isinstance(worker, dict):
        return jsonify(error='Worker profile was not found in saved state. Refresh and try again.'), 404
    name = str(worker.get('name', '')).strip()[:120]
    channel = str(worker.get('notifyChannel', 'sms')).strip().lower()
    job_title = str(offer.get('jobTitle', '')).strip()[:120]
    city = str(offer.get('city', '')).strip()[:100]
    wage = str(offer.get('wage', '')).strip()[:40]
    if not name or not job_title or not city or not wage:
        return jsonify(error='Worker, job title, city and wage are required.'), 400
    if channel not in ('sms', 'whatsapp'):
        return jsonify(error='Choose SMS or WhatsApp.'), 400
    if worker.get('notifyConsent') is not True:
        return jsonify(error='This worker has not opted in to work-offer notifications. Ask them to register and consent first.'), 400
    try:
        phone = normalize_phone(worker.get('phone'))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    body = (f'BUILDConnect work offer: {job_title} in {city}. Wage: Rs {wage}/day. '
            'Open BUILDConnect or contact the employer for details. Reply STOP to opt out where supported.')
    stamp = now()
    status, provider_sid, error = 'failed', None, None
    try:
        message = send_work_notification(phone, channel, body, {'1': job_title, '2': city, '3': wage})
        status, provider_sid = 'submitted', getattr(message, 'sid', None)
    except Exception as exc:
        # Keep the user-facing error useful without exposing credentials.
        error = str(exc)[:500]
    with connect_db() as db:
        cur = db.execute('''INSERT INTO work_offers(worker_name,phone,channel,job_title,city,wage,status,provider_sid,error,created_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?) RETURNING id''',
                         (name, phone, channel, job_title, city, wage, status, provider_sid, error, stamp))
        offer_id = cur.fetchone()['id']
        db.execute('INSERT INTO api_events(event,payload,created_at) VALUES(?,?,?)',
                   ('work_offer_' + status, json.dumps({'offer_id': offer_id, 'channel': channel, 'worker': name}), stamp))
    if status == 'failed':
        return jsonify(ok=False, offer_id=offer_id, status=status, error=error), 502
    return jsonify(ok=True, offer_id=offer_id, status=status,
                   message='Notification submitted to Twilio. This does not guarantee delivery; check provider status.'), 201


@app.get('/api/work-offers')
@login_required
def list_work_offers():
    with connect_db() as db:
        rows = db.execute('''SELECT id,worker_name,channel,job_title,city,wage,status,provider_sid,error,created_at
                             FROM work_offers ORDER BY id DESC LIMIT 100''').fetchall()
    return jsonify(items=[dict(r) for r in rows])

@app.errorhandler(413)
def too_large(_error):
    return jsonify(error='Request too large.'), 413


init_db()

def create_first_admin():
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
        except sqlite3.IntegrityError:
            raise SystemExit('That email already exists; no Admin was created.')
    print('First Admin created successfully.')


if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] == 'create-first-admin':
        create_first_admin()
    elif len(sys.argv) > 1:
        raise SystemExit('Usage: python app.py [create-first-admin]')
    else:
        app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=os.environ.get('FLASK_DEBUG') == '1')
