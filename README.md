# LeaseGuard AI — Working SaaS MVP

This is a full-stack, multi-account MVP for commercial property operations. It is more than the earlier static demo: records persist in Cloudflare D1, accounts have password authentication and private sessions, and each data query is scoped to the signed-in user.

## Included working features
- Account registration, sign-in, sign-out and private session cookie
- Property register
- Tenant directory linked to properties
- Lease register with start/end dates, rent, CAM share, optional cap and renewal notice days
- Expense ledger with recoverable / non-recoverable flag
- CAM allocation preview: uses lease CAM percentage when entered; otherwise uses rentable-area pro-rata
- COI / insurance expiry tracker
- Date-based insurance and lease renewal alerts
- Portfolio dashboard
- Delete records and responsive mobile layout

## Important product boundaries
This release is a functional operational MVP, not a finished accounting/legal platform.
- CAM preview is an estimate. It does not yet model every lease's base year, gross-up, exclusions by expense category, caps by category, prior payments, or audit adjustments.
- COI records store metadata only. Document upload, OCR and automated coverage verification are not included yet.
- No Stripe billing, email/SMS delivery, AI lease extraction, external accounting integrations or formal audit trail yet.
- Do not send tenant invoices based only on a preview. Verify lease language and accounting treatment first.

## Deploy on Cloudflare Pages + D1

### 1. Create the D1 database
In Cloudflare Dashboard:
1. Open **Workers & Pages → D1 SQL Database**.
2. Create a database named `leaseguard-db`.
3. Copy its database ID.

### 2. Add the database ID
Open `wrangler.toml` and replace:
`REPLACE_WITH_YOUR_D1_DATABASE_ID`
with the real database ID.

### 3. Apply the database schema
In the D1 database's **Console**, run the complete contents of `schema.sql`.
This creates all required tables and indexes.

### 4. Upload to GitHub
Upload the contents of this ZIP to the root of a new GitHub repository. The root must contain:
- `wrangler.toml`
- `schema.sql`
- `functions/`
- `public/`

Do not upload the ZIP file itself as the website source; extract it first.

### 5. Connect Cloudflare Pages
1. Cloudflare Dashboard → **Workers & Pages** → **Create** → **Pages** → **Connect to Git**.
2. Select the repository.
3. Framework preset: **None**.
4. Build command: leave blank.
5. Build output directory: `public`.
6. Deploy.

### 6. Bind D1 to Pages
After the first deploy:
1. Open the Pages project → **Settings → Functions → D1 database bindings**.
2. Add binding name exactly: `DB`.
3. Select database `leaseguard-db`.
4. Save and trigger a new deployment.

### 7. Test
Open your Pages URL:
1. Register a test account using a unique password (10+ characters).
2. Add a property.
3. Add a tenant linked to the property.
4. Add a lease and some expenses.
5. Open CAM Reconciliation and run a preview.
6. Add an insurance record and test the alerts.

API health check: `/api/health`

## Security / operational notes
- Passwords are PBKDF2-SHA-256 hashed with per-user random salts.
- Session tokens are stored as SHA-256 hashes and sent in HttpOnly, Secure, SameSite=Lax cookies.
- Every business-data query is scoped to the authenticated user ID.
- HTTPS is required for the Secure cookie; use the Cloudflare Pages HTTPS URL.
- Add a privacy policy, terms, backup/export process, monitoring and a security review before onboarding paying customers.
