# BUILDConnect India

BUILDConnect is a First-Year Engineering Design & Innovation (EDI) prototype for construction planning and workforce coordination in India. The project combines a Flask API, a single-page React interface, and a PostgreSQL database.

## Current architecture

- **Backend:** Python 3.12+, Flask, Gunicorn
- **Frontend:** React 18, Babel Standalone, Tailwind CSS and Lucide Icons in `templates/index.html`
- **Production database:** Neon PostgreSQL through `DATABASE_URL`
- **Notifications:** database-backed in-app notifications (no paid SMS/WhatsApp provider)
- **Local development database:** SQLite
- **Hosting:** Flask web service (for example, Render) with Neon PostgreSQL

The Flask homepage serves `templates/index.html`. The root `index.html` is kept synchronized as a repository copy; make front-end changes in `templates/index.html` first.

## Accounts and approval

BUILDConnect supports these account roles:

- **Homeowner**
- **Contractor**
- **Engineer**
- **Supplier**
- **Worker**
- **Admin** (created separately; it cannot be selected during public registration)

New accounts are created in a pending state. An Admin approves accounts before they can log in and use protected features.

To create the first Admin, use a trusted terminal connected to the intended PostgreSQL database:

```powershell
python app.py create-first-admin
```

The command prompts interactively for the Admin name, email and password. It refuses to create the first Admin in local SQLite and should only be used by the project owner on the intended database. Do not put passwords or database credentials in source control, screenshots or chat.

## Implemented database-backed workflows

### Worker directory and profiles

Approved Worker accounts are listed in the Worker Directory. Workers complete and update their own profile after signing in to the Worker Portal. The directory supports search by name, trade, city or skill and dynamic trade/city filters. Only profiles linked to an approved Worker account can receive in-app work offers.

### Direct work offers

Homeowner, Engineer, Contractor and Supplier accounts can send work offers to an approved Worker account.

1. The sender selects a Worker and fills in the job title, location and daily wage.
2. BUILDConnect saves the offer in `direct_work_offers` and creates an in-app notification for the Worker.
3. The Worker can accept or decline from the notification or the dedicated Work Offers page.
4. The sender receives an in-app response notification and can track the status from **Offers Sent**.

Offer responses have separate status values: `pending`, `accepted` or `declined`. Sending a direct work offer does not automatically create a project assignment or employment contract. The direct offer workflow uses BUILDConnect in-app notifications only; it does not send SMS or WhatsApp messages. No Twilio account or paid messaging credentials are required.

### Project workspaces and invitations

Organization workspace records and membership are stored in the database. Workspace permissions are checked by the API. Project owners with the required workspace permissions can invite approved Workers, Engineers or Suppliers to a project. Invitations use a separate project-assignment workflow from direct work offers.

Workers can view projects published for worker applications and submit applications. Project owners can review applications and update their status.

### Professional directory

Approved Engineer and Supplier accounts appear in the Professional Directory. Engineers and Suppliers can update their own public profile. Professional reviews are held for Admin moderation before publication.

### SiteSentinel issue reports

Homeowner, Contractor and Engineer accounts can submit site issue reports. Reports are scoped to the account that created them. Admins can view reports, set the status to Reviewing, Resolved or Rejected, and the reporter receives an in-app notification when the status changes.

### Notifications and recorded enquiries

Notifications are stored in the database and remain available when a user signs in later. Generic directory and demonstration marketplace enquiries are stored for Admin follow-up. A recorded enquiry does not mean that a supplier, seller or professional has been contacted.

## Demonstration modules and sample data

Some modules are still demonstrations rather than live services:

- **Dashboard and budget calculator:** include sample project data and illustrative cost assumptions.
- **Material price guide:** shows sample reference prices, not a live price feed or verified availability.
- **MaterialLoop:** shows sample surplus listings; sellers, prices and quantities are not verified live inventory.
- **BrickWise:** runs a simulated waste-detection result. It does not upload or analyse an actual site photo.
- **PlanProof:** displays an illustrative quotation audit, not a current market benchmark or professional audit.
- **AquaBuild:** calculates an indicative result using the selected rainfall assumption; check local rainfall, roof area and system efficiency before making a real design decision.

Do not treat sample prices, sample listings, simulated scans, project examples or calculator outputs as quotations, engineering advice, or verified marketplace inventory.

## Run locally on Windows

From the repository folder containing `app.py` and `requirements.txt`:

```powershell
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

On Render, a typical configuration is:

- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`

Set the environment variables in the hosting dashboard, not in source code:

```text
DATABASE_URL=<Neon PostgreSQL connection string>
SECRET_KEY=<long-random-secret>
SESSION_COOKIE_SECURE=true
```

Keep `DATABASE_URL` and `SECRET_KEY` private and stable. Render deployments must have `DATABASE_URL` configured; the app intentionally refuses to fall back to temporary SQLite storage on Render.

## Tests

Run the backend regression suite from the repository root:

```powershell
python -m unittest discover -s tests -v
python -m unittest test_worker_profiles -v
```

The GitHub Actions workflow runs these commands on pushes and pull requests to `main`.

## Useful API routes

### Authentication
- `POST /api/auth/register`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/me`
- `GET /api/health`

### Workforce and offers
- `GET /api/worker-profiles`
- `GET /api/worker/my-profile`
- `POST /api/worker-profiles`
- `POST /api/work-offers`
- `GET /api/my/work-offers`
- `PATCH /api/my/work-offers/<offer_id>`
- `GET /api/my/sent-work-offers`

### Notifications
- `GET /api/notifications`
- `PATCH /api/notifications/<notification_id>/read`

### SiteSentinel
- `GET /api/my/site-issues`
- `POST /api/my/site-issues`
- `GET /api/admin/site-issues`
- `PATCH /api/admin/site-issues/<issue_id>`

### Other
- `GET /api/professional-profiles`
- `PUT /api/professional-profiles/me`
- `GET /api/requests` (Admin only)
- `POST /api/requests`
- `GET /api/events` (Admin only)

## Known production gaps

BUILDConnect is still an EDI prototype, not a completed commercial marketplace. Before using it for real projects or sensitive personal information, complete a security and privacy review, publish genuine privacy/terms documents, add account recovery and verified contact methods, define data-retention and consent handling, and test all role flows in the deployed environment. A live supplier catalogue, real-time material prices, external messaging, payments, verified reviews at scale, project contracts, and a full project scheduling/daily-log workflow are not implemented by the demonstration modules.

The presence of an API route or a successful GitHub Actions run does not prove that the latest code is deployed or that an external person has been contacted. Verify the active Render deployment and Neon environment before live testing.
