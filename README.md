# FEMIS

**Forensic Evidence Management Information System** — a role-based case and
evidence management application for forensic operations.

FEMIS brings case tracking, evidence handling, audit review, and forensic
workflows together in a web interface. It runs on Node.js with SQLite by
default; image matching runs locally, and PostgreSQL with `pgvector` is an
optional matching-storage backend.

> **Demonstration notice:** The screenshots and example records in this
> repository are synthetic. Do not use real case, evidence, or personal data
> in public screenshots, sample files, or issue reports.

## Screenshots

| Sign in | Operations dashboard |
| --- | --- |
| ![FEMIS sign-in page](screenshots/sign-in.png) | ![FEMIS dashboard with case totals, evidence capacity, workload, and audit analytics](screenshots/dashboard.png) |
| Case management | Evidence matching |
| ![FEMIS case list with synthetic training cases and status filters](screenshots/case-management.png) | ![Evidence Match Matrix with local comparison tools and forensic-use notice](screenshots/evidence-matching.png) |

The matching screen intentionally shows no comparison results. Similarity
scores are investigative leads only; they are not identity probabilities,
forensic conclusions, or a substitute for examiner review.

## What FEMIS includes

- **Case management:** create and track cases, statuses, assignments, case
  history, and related records.
- **Evidence workflows:** record evidence, handle image uploads, generate
  integrity hashes and handover QR codes, and prepare courtroom-oriented case
  packets.
- **Access control:** administrator, forensic, and officer roles with
  permission checks on protected pages and operations.
- **Auditing:** review access and case activity, verify the audit hash chain,
  and inspect flagged anomalies.
- **Forensic image matching:** compare images or run a case evidence-photo
  matrix using locally generated image embeddings. SQLite is the default
  matching store; PostgreSQL with `pgvector` is optional.
- **Encrypted case messages:** case-note content is encrypted at rest with
  AES-256-GCM when a message-encryption key is configured.
- **Offline field mode:** save encrypted notes and coordinate observations for
  later synchronization. Evidence uploads are not available offline.
- **Operational views:** review workload, case-resolution, and evidence-capacity
  analytics from recorded application data.

See [ENTERPRISE_FEATURES.md](ENTERPRISE_FEATURES.md) and
[MATCHING_SETUP.md](MATCHING_SETUP.md) for implementation and operational
details.

## Requirements

- Node.js **22 or later** and npm (required by `better-sqlite3` 13).
- Python **3.10 or later** for the optional local image-embedding worker.
- PostgreSQL with `pgvector` **0.5 or later** only if choosing the optional
  PostgreSQL matching backend.

## Run locally

The following commands are for PowerShell on Windows.

1. Clone the repository and install the Node.js dependencies:

   ```powershell
   git clone https://github.com/sumith006/forensic.git
   cd forensic
   npm ci
   ```

2. Create a local environment file and edit it:

   ```powershell
   Copy-Item .env.example .env
   notepad .env
   ```

   For local HTTP development, set `NODE_ENV=development`. Replace the
   placeholder `ADMIN_INITIAL_PASSWORD` with a unique password of at least 12
   characters. Generate separate values for the session and handoff secrets,
   and a 64-character hexadecimal encryption key:

   ```powershell
   node -e "const c=require('node:crypto'); console.log('SESSION_SECRET='+c.randomBytes(48).toString('hex')); console.log('HANDOFF_SECRET='+c.randomBytes(48).toString('hex')); console.log('CASE_MESSAGE_ENCRYPTION_KEY='+c.randomBytes(32).toString('hex'))"
   ```

   Copy each generated value into its matching `.env` entry. Keep `.env`
   private; it is excluded by `.gitignore`. The encryption key must remain
   stable to decrypt existing case messages.

3. Start the web server:

   ```powershell
   npm run dev
   ```

4. Open [http://localhost:3000](http://localhost:3000) and sign in as
   `admin@fds.com` with the password you set in `ADMIN_INITIAL_PASSWORD`.

On a new local database, FEMIS initializes the administrator account
automatically. The default local database is `data/femis.db`; uploaded evidence
is stored under `storage/evidence`. Both are local application data, not source
files. Back them up securely as part of your deployment process.

To start the desktop Electron app instead of the web development server, use
`npm start`.

## Optional local image matching

Install the project-local Python environment and matching dependencies:

```powershell
npm run matching:model:install
```

The first model start downloads its pretrained weights; later runs use the
local cache. Inference is performed on the FEMIS machine. For optional
PostgreSQL/`pgvector` configuration and matching behavior, see
[MATCHING_SETUP.md](MATCHING_SETUP.md).

Image similarity is a triage aid only. It does not establish identity, and
scores must not be interpreted as identity probabilities or forensic
conclusions. A qualified human examiner must independently assess any potential
match.

## Configuration and deployment

Configuration is read from environment variables; `.env.example` lists the
available settings. Common paths and options include:

| Setting | Purpose |
| --- | --- |
| `PORT` | HTTP port (defaults to `3000`). |
| `DB_PATH` | SQLite database path (defaults to `./data/femis.db`). |
| `EVIDENCE_DIR` | Evidence storage directory (defaults to `./storage/evidence`). |
| `MAX_UPLOAD_BYTES` | Maximum upload size (defaults to 10 MiB). |
| `MATCHING_DATABASE_URL` | Optional PostgreSQL URL for matching data. |

For production, set `NODE_ENV=production`, provide unique strong
`SESSION_SECRET` and `HANDOFF_SECRET` values, provide a stable 64-character
hexadecimal `CASE_MESSAGE_ENCRYPTION_KEY`, and set a unique
`ADMIN_INITIAL_PASSWORD` before initializing a clean database. Production also
requires HTTPS behind a trusted reverse proxy; set `TRUST_PROXY` to the actual
trusted hop count or subnet for your deployment. Do not expose the app or its
database/evidence storage to untrusted networks without an appropriately
secured deployment.

The local HTTP instructions above are for development only. Review
[ENTERPRISE_FEATURES.md](ENTERPRISE_FEATURES.md) for security-sensitive
configuration, encryption-key handling, offline synchronization, and
operational caveats before deployment.

### Docker Compose deployment

The default stack is a single `femis` container. SQLite data (`/app/data`),
evidence files (`/app/storage/evidence`) and the model cache are kept in named
volumes, so they survive `docker compose up --build` and container recreation.

Required `.env` values: `SESSION_SECRET`, `HANDOFF_SECRET`,
`CASE_MESSAGE_ENCRYPTION_KEY`, `ADMIN_INITIAL_PASSWORD`, `TRUST_PROXY`.

```bash
cp .env.example .env
node -e "const c=require('node:crypto'); for (const n of ['SESSION_SECRET','HANDOFF_SECRET']) console.log(n+'='+c.randomBytes(48).toString('hex')); console.log('CASE_MESSAGE_ENCRYPTION_KEY='+c.randomBytes(32).toString('hex'))"
# paste the values into .env, set ADMIN_INITIAL_PASSWORD (>=12 chars) and TRUST_PROXY=1
docker compose up -d --build
```

**HTTPS is mandatory in production.** Session cookies are `Secure`, so signing in
over plain `http://host:3000` fails with "419 Invalid Token". Put a TLS reverse
proxy or load balancer in front of port 3000 and set `TRUST_PROXY` to the number
of proxy hops (usually `1`). The proxy must send `X-Forwarded-Proto: https`.
For a quick local test over HTTP use `NODE_ENV=development` instead.

Optional extras:

- Local image matching in the container: `INSTALL_MATCHING=true docker compose build`
  (adds OpenCLIP + CPU PyTorch; the image grows by about 2 GB).
- PostgreSQL + pgvector for matching data:
  `docker compose -f docker-compose.yml -f docker-compose.pgvector.yml up -d --build`
  (needs `POSTGRES_PASSWORD` in `.env`).
- The RAG case-search page needs the offline models in `models/` and a Chroma
  index; it is not included in the container and shows a "not available" message.

Platform deploys without Docker (Render, Railway, etc.): use Node 22, set the
same environment variables, mount a persistent disk for `DB_PATH` and
`EVIDENCE_DIR`, and set `TRUST_PROXY=1`.

## Tests

Run the Node.js test suite with:

```powershell
npm test
```

## Project structure

| Path | Contents |
| --- | --- |
| `server.js` | Express application and HTTP/Socket.IO server. |
| `src/` | Authentication, database access, routes, and services. |
| `views/` | Server-rendered EJS pages. |
| `public/` | Browser assets and progressive web app files. |
| `matching-model/` | Local image-matching worker. |
| `python-rag/` | Python retrieval and synchronization utilities. |
| `tests/` | Node.js tests. |
| `postgres/` and `migration_vector.sql` | PostgreSQL schema and vector migration resources. |
| `screenshots/` | Synthetic UI screenshots used in this README. |
