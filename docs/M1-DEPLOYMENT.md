# M1 — Local development and first-device provisioning

## Local Worker setup

1. Create a Cloudflare D1 database named `haven-db`.
2. Copy `apps/worker/.dev.vars.example` to `apps/worker/.dev.vars`.
3. Keep the local values as `RP_ID=localhost` and `APP_ORIGIN=http://localhost:5173` for local development only.
4. The Wrangler file contains an all-zero **local-only placeholder** D1 ID. Replace it with the real D1 database ID before any remote command.
5. Install/authenticate Wrangler, then apply migrations locally or remotely as appropriate:

   ```sh
   pnpm build
   pnpm --filter @haven/worker exec wrangler d1 migrations apply haven-db --local --config wrangler.toml
   pnpm --filter @haven/worker exec wrangler dev --config wrangler.toml --port 8787
   ```

6. In another terminal, run the client:

   ```sh
   pnpm dev
   ```

The Vite development server proxies `/api` to the local Worker. The Worker serves the built client assets from `apps/client/dist`; the browser origin is `http://localhost:5173` while developing through Vite, and the WebAuthn RP ID is `localhost`. Secure cookies are required; modern browsers treat localhost as a secure context for this purpose. The Worker refuses to start its API when `APP_ORIGIN` is not an exact origin, is not HTTPS (except localhost), or is outside the configured RP ID.

## Production configuration

Before deployment:
- Bind the production D1 database as `DB`.
- Keep `keep_vars = true` in `apps/worker/wrangler.toml` so dashboard-configured `RP_ID` and `APP_ORIGIN` are preserved by Wrangler deployments.
- Configure `RP_ID` to the exact host name of the client origin (for example, `chat.example.com`, without scheme or path).
- Configure `APP_ORIGIN` to the exact HTTPS origin (for example, `https://chat.example.com`).
- The Worker is configured to serve the built client from the same origin, so deploy the client and API together. Do not use broad wildcard origins.
- Apply migrations to the production D1 database.
- Review Cloudflare rate limits, logs, backups, and account recovery procedures before enrolling real devices.

Do not deploy the example localhost values. The current Wrangler config intentionally contains an all-zero local-only D1 ID and is not deployable remotely until replaced.

## Issuing the first-device invitation

There is deliberately no public admin or invitation-creation endpoint. An operator with authorized Wrangler access issues a one-time invitation from a trusted terminal:

```sh
node scripts/issue-first-device-invitation.mjs owner-a
# or
node scripts/issue-first-device-invitation.mjs owner-b
```

The script generates a 256-bit random token, stores only its SHA-256 digest in D1, and prints the raw token once after the database write succeeds. CI also runs both operator scripts on a Windows runner with a mocked pnpm/Wrangler command, validating cmd.exe quoting and temporary SQL paths containing spaces without contacting Cloudflare. This is a shell-invocation smoke test, not a real remote provisioning run. The invitation expires after 60 minutes and is single-use. Deliver it to the intended account owner through a private channel; do not put it in source control, tickets, logs, screenshots, or chat history.

## M1 API overview

- `POST /api/auth/bootstrap/options` and `POST /api/auth/bootstrap/verify`: first device using the one-time invitation.
- `POST /api/auth/login/options` and `POST /api/auth/login/verify`: discoverable passkey authentication.
- `POST /api/devices/requests`: create a pending additional-device request.
- `POST /api/devices/requests/status` with `{ pairingToken }`: check the pending device's approval state. Pairing bearer tokens are sent in the request body, never in URLs.
- `GET /api/devices/requests`: list requests on an authenticated active device.
- `POST /api/auth/step-up/options` with `{ contextId }`: request a fresh passkey assertion bound to a sensitive action.
- `POST /api/devices/requests/approve` with `{ requestId, pairingCode, response }`: compare the code shown on the new device and approve only after a fresh passkey assertion.
- `POST /api/devices/requests/deny` with `{ requestId }`: deny a pending request.
- `POST /api/devices/requests/registration/options` and `POST /api/devices/requests/registration/verify`: enroll the approved device's passkey.
- `GET /api/devices`: list account devices.
- `POST /api/devices/:id/revoke` with a fresh passkey assertion: revoke a device and its sessions.
- `POST /api/auth/logout` and `POST /api/auth/logout-all`: revoke one or all account sessions.

Sessions are opaque, seven-day tokens stored only as SHA-256 digests in D1 and delivered through Secure, HttpOnly, SameSite=Strict cookies. State-changing browser requests require the exact configured `Origin`. The Worker rate-limits authentication, pairing initiation, pairing registration, and step-up challenges by a one-way hash of the client IP. Pairing requests are capped at three outstanding requests per account. JSON request bodies are limited to 64 KiB. A scheduled hourly cleanup expires stale requests and removes old challenges, rate-limit buckets, invitations, and sessions.

## Security boundary

M1 authenticates account access and authorizes passkey credentials. Both device-bound and synced/multi-device passkeys are accepted for platform compatibility. Approval authorizes the credential, not a unique physical device; one synced passkey may be available on multiple devices. Registration excludes credentials belonging to currently active devices, while credentials associated only with revoked devices may be enrolled again. M1 does not establish E2EE device identity, exchange message keys, encrypt messages, or provide cryptographic recovery. Those are separate M2 requirements. Do not treat an approved passkey as E2EE-trusted until M2 device verification is implemented.

## Static asset security headers

The client build includes `apps/client/public/_headers`. Cloudflare Workers Static Assets applies this file to static responses, including the content security policy, framing protection, MIME sniffing protection, referrer policy, and permissions policy. Worker-generated API responses set their own no-store and security headers.


## Lost-device account recovery

M1 includes an operator-only recovery script for an account whose authorized devices are all lost or reset. It revokes every session and device for the selected account, invalidates pending authorizations and pairing windows, removes the account's passkey credential records, resets first-device enrollment, and issues a fresh one-time invitation. This is intentionally destructive and must be run only by the trusted operator after independently verifying the account owner's identity through an out-of-band process.

After remote D1 migrations are applied, run from the repository root:

```sh
HAVEN_CONFIRM_ACCOUNT_RECOVERY=owner-a node scripts/recover-account.mjs owner-a
```

Use `owner-b` for the other account. The environment confirmation must exactly match the account argument. The invitation is printed once and must be shared privately. This is a manual operator procedure, not a public API or self-service recovery flow.
