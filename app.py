from __future__ import annotations
import json, os, sqlite3, re
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, jsonify, request, send_file

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get('BUILDCONNECT_DB', BASE_DIR / 'instance' / 'buildconnect.sqlite3'))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024


def connect_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect_db() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS app_state (
            id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL,
            updated_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
            target TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS api_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL,
            payload TEXT NOT NULL, created_at TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS work_offers (
            id INTEGER PRIMARY KEY AUTOINCREMENT, worker_name TEXT NOT NULL,
            phone TEXT NOT NULL, channel TEXT NOT NULL, job_title TEXT NOT NULL,
            city TEXT NOT NULL, wage TEXT NOT NULL, status TEXT NOT NULL,
            provider_sid TEXT, error TEXT, created_at TEXT NOT NULL)''')


def now():
    return datetime.now(timezone.utc).isoformat()


@app.get('/')
def index():
    # Serve the React/JSX HTML directly; Jinja would parse JavaScript curly braces.
    return send_file(BASE_DIR / 'templates' / 'index.html')


@app.get('/api/health')
def health():
    return jsonify(status='ok', service='BUILDConnect API', database='sqlite', timestamp=now())


@app.get('/api/state')
def get_state():
    with connect_db() as db:
        row = db.execute('SELECT payload, updated_at FROM app_state WHERE id=1').fetchone()
    if not row:
        return jsonify(initialized=False)
    data = json.loads(row['payload'])
    data.update(initialized=True, updated_at=row['updated_at'])
    return jsonify(data)


@app.put('/api/state')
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
        cur = db.execute('INSERT INTO requests(kind,target,details,created_at) VALUES(?,?,?,?)',
                         (kind, target, json.dumps(details, ensure_ascii=False), stamp))
        request_id = cur.lastrowid
    return jsonify(ok=True, id=request_id, message='Request saved. No SMS, phone call, or external message was sent.'), 201


@app.get('/api/requests')
def list_requests():
    with connect_db() as db:
        rows = db.execute('SELECT id,kind,target,details,created_at FROM requests ORDER BY id DESC LIMIT 100').fetchall()
    return jsonify(items=[{**dict(r), 'details': json.loads(r['details'])} for r in rows])


@app.get('/api/events')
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
def create_work_offer():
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
                            VALUES(?,?,?,?,?,?,?,?,?,?)''',
                         (name, phone, channel, job_title, city, wage, status, provider_sid, error, stamp))
        offer_id = cur.lastrowid
        db.execute('INSERT INTO api_events(event,payload,created_at) VALUES(?,?,?)',
                   ('work_offer_' + status, json.dumps({'offer_id': offer_id, 'channel': channel, 'worker': name}), stamp))
    if status == 'failed':
        return jsonify(ok=False, offer_id=offer_id, status=status, error=error), 502
    return jsonify(ok=True, offer_id=offer_id, status=status,
                   message='Notification submitted to Twilio. This does not guarantee delivery; check provider status.'), 201


@app.get('/api/work-offers')
def list_work_offers():
    with connect_db() as db:
        rows = db.execute('''SELECT id,worker_name,channel,job_title,city,wage,status,provider_sid,error,created_at
                             FROM work_offers ORDER BY id DESC LIMIT 100''').fetchall()
    return jsonify(items=[dict(r) for r in rows])

@app.errorhandler(413)
def too_large(_error):
    return jsonify(error='Request too large.'), 413


init_db()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=os.environ.get('FLASK_DEBUG') == '1')
