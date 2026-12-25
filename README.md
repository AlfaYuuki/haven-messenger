# HAVEN

A private, two-account, cross-platform messenger. See `docs/PRD.md`, `docs/ROADMAP.md`, and `docs/ARCHITECTURE.md`.

> **Development status:** M1 passkey authentication and device authorization are under active security remediation. HAVEN is not production-ready. End-to-end encryption (E2EE), message delivery, encrypted attachments, and calls are not implemented yet.

> Security notice: this repository is public by decision. Never commit credentials, API tokens, private keys, real user data, production identifiers, or unencrypted conversation exports. Public source code does not make private account data public.

## Development

Prerequisites: Node.js 22+, pnpm 10+, Git.

```bash
corepack enable
pnpm install
pnpm dev
pnpm test
pnpm typecheck
pnpm build
```

For local Worker/D1 setup and first-device provisioning, follow [M1 deployment instructions](docs/M1-DEPLOYMENT.md). The local D1 ID in Wrangler config is a placeholder and must never be used for remote deployment.

## Platform status

- **Web:** React + TypeScript + Vite client with passkey sign-in, controlled first-device setup, device pairing, approval, revocation, and session controls.
- **Desktop / Android:** Tauri 2 packaging remains planned; native shells and secure-storage behavior still need implementation and validation.
- **Backend:** Cloudflare Worker + D1 authentication implementation; production D1 and HTTPS origin are not configured.
- **E2EE:** Not implemented. M1 account/device authorization does not establish cryptographic device trust.
- **Messaging, attachments, voice messages, and calls:** Not implemented.

## Security

Read [SECURITY.md](docs/SECURITY.md), [THREAT-MODEL.md](docs/THREAT-MODEL.md), and [M1-IDENTITY-AUTH.md](docs/M1-IDENTITY-AUTH.md) before contributing. Do not represent the current branch as secure or production-ready.
