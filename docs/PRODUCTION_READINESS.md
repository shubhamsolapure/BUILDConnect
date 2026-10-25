# BUILDConnect production-readiness checklist

This project is being hardened incrementally. Passing automated tests does **not** mean the site is penetration-tested or that every demo module is production-ready.

## Production data and database

- Use a managed PostgreSQL database for the public Render service. Configure `DATABASE_URL` in Render with the private/internal connection string when supported.
- Configure a stable, randomly generated `SECRET_KEY` in Render. Keep it out of source control and chat.
- Take a verified database backup before deployment or schema changes. Confirm that a restore works in a separate test database.
- Schema creation is idempotent; this update adds indexes and does not delete or rewrite existing project records.
- Do not configure a production service to fall back to ephemeral SQLite. The application intentionally refuses to start on Render without `DATABASE_URL`.
- Do not copy the local SQLite database over the production database as a shortcut. Any future legacy-data migration must be planned, backed up, deduplicated, and verified separately.

## Workspace capabilities in this release

- Organization-scoped project listing and creation.
- Project creation and editing for workspace owners, workspace admins, and explicitly assigned editors. Ordinary members and viewers are read-only.
- Project deletion restricted to workspace owners/admins, with an explicit browser confirmation.
- Listing workspace members, adding approved accounts, changing their workspace role, and removing members without deleting their records.
- Ordinary members and viewers are read-only. Workspace access is checked server-side on every request; global Admin status does not automatically grant access to private workspaces.
- Record JSON payloads are bounded to 100 KB and database lookups use indexes.
- Automated regression tests cover authentication, workspace isolation, viewer restrictions, project CRUD, and member removal.
- GitHub Actions runs the Python regression suite for pull requests and pushes to main.

## Required launch checks in Render

1. Confirm `DATABASE_URL`, `SECRET_KEY`, and `SESSION_COOKIE_SECURE=true` are set in the service environment.
2. Confirm the database is the intended persistent PostgreSQL database and that a recent backup exists.
3. Deploy the reviewed pull request through the normal deployment process.
4. Check `/api/health` returns HTTP 200 and reports PostgreSQL.
5. Test registration, Admin approval, login/logout, creating a workspace, creating/editing/deleting a test project, and member permissions using separate test accounts.
6. Test that a non-member cannot access a workspace and that a viewer cannot mutate records.
7. Check Render logs for startup errors and verify the GitHub Actions test run is green.
8. Test restore/rollback procedures before inviting real users.

## Important limitations before public commercial use

- The legacy dashboard data and sample marketplace profiles still include demo/sample content and are not equivalent to fully tenant-isolated, verified listings. Do not represent sample people, availability, prices, ratings, or project details as verified facts.
- Existing legacy shared data has not been migrated into organization workspaces. Do not assume it belongs to the logged-in user.
- This release does not provide email verification, secure password-reset flow, MFA, an independent rate limit by IP/device, audit-log retention controls, ownership transfer, billing, dispute handling, or a full privacy/consent lifecycle.
- SMS/WhatsApp workflows need provider configuration, verified opt-in, delivery-status callbacks, and compliant opt-out processing before production use. A successful provider submission is not proof of delivery.
- A production launch should include independent security review, dependency scanning, backup/restore drills, accessibility/browser testing, privacy/terms review, and monitoring/alerting.

Never paste passwords, API tokens, database URLs, or Twilio credentials into source files or support chats.
