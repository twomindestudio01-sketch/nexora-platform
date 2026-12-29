# NEXORA — Business Operating System MVP

A runnable, single-server MVP containing a responsive frontend and a Node.js backend. It is intentionally dependency-free and uses Node's built-in modules.

## Start it

Requirements: Node.js 20 or newer.

1. Extract the ZIP.
2. Open a terminal in the extracted `NEXORA-Platform` folder.
3. Run `npm start`.
4. Open `http://127.0.0.1:3000`.
5. Create an account and workspace.

No `npm install` is required because this MVP has no third-party runtime dependencies.

## Included working features

- Sign-up, sign-in, sign-out, session cookie, password hashing with scrypt.
- Separate workspace created for each new account.
- Workspace-scoped product, order, customer, and support-ticket records.
- Dashboard metrics calculated from saved records.
- Add products, customers, orders, support tickets.
- Update stock, complete orders, change ticket status, and add ticket replies.
- CSV export for workspace records.
- Rule-based assistant that answers limited questions using the signed-in workspace's records.
- Responsive desktop/mobile interface and custom NEXORA SVG logo.
- Local JSON persistence in `data/nexora-data.json`.

## Important scope and production warning

This is an early local MVP, not a production-ready SaaS. The JSON file store is suitable for a single-user/single-process prototype, not concurrent production workloads. Before public deployment, replace it with a managed database (for example PostgreSQL), add migrations, robust rate limiting, email verification, password reset, audit logs, automated backups, monitoring, a tested CSRF strategy, formal authorization tests, and HTTPS deployment. Review security and privacy requirements before handling real customer information.

The assistant is rule-based and local. It is not a connected generative AI model. To add real AI, use a server-side provider integration, keep credentials out of browser code, scope retrieval to the authenticated workspace, and add usage controls. Shopify is not connected yet; add OAuth and request only the scopes actually needed.

## Data and backup

All records are stored in `data/nexora-data.json`. Back up this file before upgrading or moving the project. Do not upload real customer records to a public repository.

## Architecture

- `server.js`: HTTP server, auth, API routes, workspace scoping, local data persistence.
- `public/index.html`: application shell and screens.
- `public/styles.css`: responsive visual theme.
- `public/app.js`: frontend interactions and API client.
- `public/logo.svg`: editable vector logo.
- `data/`: local database file is created on first run.

## First build milestone

The goal of this MVP is to prove the end-to-end workflow locally: create an account, create a workspace, save operational records, see dashboard metrics, and manage support tickets. Multi-tenant security, database reliability, external integrations, and production operations require further engineering and tests before launch.
