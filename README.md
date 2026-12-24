# HAVEN

A private, two-account, cross-platform messenger. See `docs/PRD.md` and `docs/ROADMAP.md`.

> Security notice: this repository is public by decision. Never commit credentials, API tokens, private keys, real user data, production identifiers, or unencrypted conversation exports. M0 contains no real authentication or cryptography and is not a usable secure messenger.

## M0 development

Prerequisites: Node.js 22+, pnpm 10+, Git.

```bash
corepack enable
pnpm install
pnpm dev
pnpm test
pnpm typecheck
pnpm build
```

The web client runs on Vite. The Worker source is a deliberately minimal health-check skeleton. Cloudflare deployment configuration will be added after validating the current `cf` CLI workflow and account bindings; this starter intentionally does not introduce Wrangler configuration.

## Platform status

- Web: Vite starter UI.
- Desktop / Android: Tauri 2 packaging is planned; native shells must be initialized and validated with the installed Tauri toolchain in M0.
- Backend: Worker handler skeleton; not deployed.
- E2EE, authentication, persistence, messaging and calls: not implemented.

## Security

Read `docs/SECURITY.md` before contributing. Do not represent this M0 scaffold as secure or production-ready.
