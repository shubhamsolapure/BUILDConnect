# BUILDConnect India — Work-offer notification starter

Flask + SQLite backend for the supplied React-in-a-single-HTML-file frontend, with optional Twilio SMS / WhatsApp work-offer notifications.

## New work-offer workflow

1. A worker registers and explicitly checks the notification consent box, chooses SMS or WhatsApp, and enters their phone in international format (example: `+919876543210`).
2. The employer clicks **Send SMS / WhatsApp Offer** on that worker's card and enters the job title, location and daily wage.
3. Flask checks consent and phone format, attempts the Twilio send, and records the outcome in SQLite. A successful API response means Twilio accepted the request, not that the phone received it.
4. `GET /api/work-offers` returns recent offer attempts. Keep this endpoint private before production use.


## Authentication and Admin approval

- Public registration never accepts the `Admin` role. New registrations are stored as `pending` and are not logged in automatically. Login is rejected until an Admin approves the account.
- The first Admin must be created from a trusted server/console environment with `python app.py create-first-admin`. The command prompts interactively for the Admin name, email, and a password (minimum 14 characters); the password is not passed as a command-line argument or stored in source. It refuses to create a second bootstrap Admin. Do not expose this command as a web route.
- On the deployed service, run the command only in a private shell/console that uses the same persistent database path as the web service. If your hosting plan does not provide a secure shell, run it from a controlled environment connected to the same persistent database; do not create an Admin in a separate temporary SQLite file. Keep `SECRET_KEY` private and stable.
- Log in as Admin, then use the **Pending account approvals** panel to approve registrations. Admin-only API routes are `GET /api/admin/pending-users` and `POST /api/admin/users/<id>/approve`; server-side role checks enforce access.

## Authentication (details)

- Register at the sign-in screen with a name, email, role, and password of at least 10 characters. Registration requires Admin approval before login or protected features are available.
- Passwords are stored as Werkzeug password hashes, never as plaintext. Login establishes a server-signed Flask session cookie; the cookie is HttpOnly and SameSite=Lax. HTTPS deployments should set \`SESSION_COOKIE_SECURE=true\`.
- Set a long, random \`SECRET_KEY\` in Render's environment settings. Do not use the local-development fallback secret in production.
- The API routes for shared state, requests, events, and work offers require an approved logged-in session. Only Homeowner, Engineer, and Contractor accounts can submit work offers. Admin cannot be self-selected at registration.
- This is an initial authentication layer, not a complete production security review. The app's main project/worker/material data is still shared across authenticated accounts, and object-level ownership, email verification, password reset, login rate limiting, full CSRF protection, and automated STOP handling still need implementation before real users or sensitive data are used.
- Existing anonymous API clients will receive HTTP 401 from protected routes. The health endpoint remains public.

Required Render environment variables:
\`\`\`text
SECRET_KEY=<long-random-secret>
SESSION_COOKIE_SECURE=true
\`\`\`

## Run locally on Windows

From the folder containing `app.py` and `requirements.txt`, run:

```powershell
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. The app runs without Twilio credentials, but actual sending will return a clear configuration error until Twilio is configured.

## Configure Twilio

1. Create a Twilio account and find the Account SID and Auth Token in the Twilio Console. Keep them secret.
2. For SMS, acquire/configure a Twilio SMS-capable sender and set `TWILIO_SMS_FROM`. Sending and pricing/recipient rules depend on your account and destination country.
3. For WhatsApp testing, activate Twilio's WhatsApp Sandbox and have each test recipient join it first. Set `TWILIO_WHATSAPP_FROM` to the exact WhatsApp sender shown by Twilio (often `whatsapp:+14155238886`).
4. Set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_SMS_FROM`, and `TWILIO_WHATSAPP_FROM` as environment variables. Do not paste secrets into source code, screenshots, GitHub, or this chat.
5. WhatsApp policy: free-form messages are generally allowed only within the 24-hour customer-service window after the user messages your business. For business-initiated offers outside that window, configure an approved WhatsApp template and set `TWILIO_WHATSAPP_CONTENT_SID`; the approved template must have placeholders `{{1}}`, `{{2}}`, and `{{3}}` corresponding to job title, city, and wage.

PowerShell example for a temporary local test (replace placeholders privately in your own terminal):

```powershell
$env:TWILIO_ACCOUNT_SID="AC..."
$env:TWILIO_AUTH_TOKEN="your-token"
$env:TWILIO_SMS_FROM="+1..."
$env:TWILIO_WHATSAPP_FROM="whatsapp:+14155238886"
python app.py
```

## Deploy online with Render

1. Connect your private GitHub repository in Render. Exclude `.venv`, `.env`, and database files from source control.
2. In Render, create a **Web Service** and connect the repository. Build command: `pip install -r requirements.txt`; start command: `gunicorn app:app`. The included `render.yaml` is a starting point.
3. In Render's Environment settings, add the Twilio variables from `.env.example`. Never commit actual credentials.
4. Configure a persistent disk/database first; set `BUILDCONNECT_DB` to a path on that disk if using SQLite. Deploy the branch/PR only after review.
5. Open Render's private Shell/console (if available), ensure it uses the same `BUILDCONNECT_DB` and `SECRET_KEY` as the service, and run `python app.py create-first-admin`. Use the interactive prompts; never put the password in a command, environment variable, or source file. If no secure shell is available, use a managed persistent database and a controlled one-off admin bootstrap procedure—do not bootstrap against a separate ephemeral SQLite database.
6. Log in as Admin, approve a test registration, and verify that an unapproved account cannot log in or call protected API routes. Then test the public HTTPS URL.

**Important storage warning:** this starter uses SQLite. A typical cloud web service filesystem can be ephemeral, so database records may disappear on redeploy/restart unless a persistent disk is configured and `BUILDCONNECT_DB` points to it. For a real public marketplace, migrate to managed PostgreSQL before collecting real worker details. Do not use real personal data in the demo until authentication, access controls, rate limits, CSRF/security controls, privacy policy, and opt-out handling are implemented.

## Important limitations

- Demo worker cards may be fictional. They do not have consent; sending is blocked unless the worker explicitly opted in. Test only with your own number or a person who knowingly consented.
- This prototype does not yet authenticate employers, prevent unauthorized offer sending, verify worker identities, handle incoming STOP replies automatically, or process delivery-status callbacks. Do not expose it as a production marketplace yet.
- WhatsApp Sandbox recipients must join the Sandbox. Production WhatsApp requires sender setup and template approval for business-initiated messages. SMS/WhatsApp charges and restrictions may apply.
- Twilio submission is not proof of delivery. Check the message status in the Twilio Console.
- BrickWise scan and PlanProof price comparison remain simulations/sample data.

## API

- `GET /api/health` — health check
- `GET/PUT /api/state` — prototype app state
- `POST /api/work-offers` — attempt an opted-in worker notification
- `GET /api/work-offers` — recent notification attempts (protect before production)
- `GET/POST /api/requests` — request records
- `GET /api/events` — recent API events
