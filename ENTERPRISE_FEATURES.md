
# FEMIS enterprise features

## Configuration

Case notes are encrypted with AES-256-GCM before they are written to SQLite.
Set `CASE_MESSAGE_ENCRYPTION_KEY` to a stable, randomly generated 32-byte key
encoded as 64 hexadecimal characters. Generate one locally with:

```powershell
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Put the output in the local, untracked `.env` file and keep a protected backup
in the deployment secret manager. Do not commit the key. Production startup
requires it. Losing or changing the key makes existing encrypted case messages
unreadable; key rotation is not currently supported.

For production, also replace the example `SESSION_SECRET` and
`HANDOFF_SECRET` with separate random secrets and configure `TRUST_PROXY` for
the trusted HTTPS-terminating proxy. Restart FEMIS after changing environment
configuration.

## Live case collaboration

Socket.IO uses the Express session and authorizes users before they can join
case rooms. Case status, evidence, internal-note, and completed handover
changes publish safe audit metadata to connected viewers; message text is
never sent over the socket. Clients refresh the case view to load authorized
data. Socket authorization and case assignment are rechecked periodically.

## Offline field mode

Use FEMIS over HTTPS (or localhost during development), open an authorized
case while online, and set a local passphrase of at least eight characters
before going into the field. Draft notes and coordinate observations are
encrypted in browser IndexedDB using PBKDF2-derived AES-GCM keys. Evidence
file uploads are not available offline.

The service worker caches the static application shell only. It deliberately
does not cache authenticated case/admin pages or evidence files. To synchronize,
return online, sign in with the originating account, unlock the same local
passphrase, and leave the case view open. The server rechecks account
ownership, case access, coordinates, and CSRF before accepting each record;
retries are idempotent. If background sync is unavailable, synchronization
starts when the page detects that connectivity has returned. A lost local
passphrase cannot be recovered, so unsynchronized drafts may become
unreadable.

## Courtroom presentation

Open **Presentation Mode** from a case detail page. It provides a print-ready
overview, evidence/fingerprint exhibits, case timeline, and a SHA-256 audit
chain verification result. Evidence files remain protected by the normal
case-access checks. The seal reports the chain state when the page was
generated; it is not a substitute for independent evidence validation or
court procedures.

## Encrypted case messages

Users need the `message_cases` permission and case access to view or add
internal notes and field observations. Note content is encrypted before
storage; audit entries identify the case/message operation without recording
plaintext. Offline synchronization accepts notes and coordinate observations
only.

## Workload and operational analytics

The administrator dashboard reports:

- Average calendar days to the first recorded case closure, grouped by closure
  month.
- Historical cumulative evidence records alongside the currently configured
  locker capacity. Past capacity-setting history is not tracked.
- Pending and in-progress work items per laboratory technician.
- A 28-day anomaly heatmap using daily finding counts and average risk scores.

Administrators with `manage_locker_capacity` can set locker capacity from 1 to
1,000,000 items. Administrators with `manage_forensic_workload` can assign
work items to an open case and technician, then mark them pending, in progress,
or completed. Workload changes are included in the audit chain.
