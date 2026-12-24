# Security policy and M0 warning

HAVEN is not secure or production-ready at M0. No authentication, cryptography, message transport or storage is implemented in this scaffold.

Because the repository is public:
- Never commit API tokens, passwords, private keys, signing keys, real user data or production environment files.
- Use placeholders in examples and `.env.example` only.
- Do not place private identity material in GitHub Actions logs or artifacts.
- Review dependencies and lockfile changes.
- Treat issue reports and logs as potentially public.

Security design requirements:
- Use established audited protocols; no home-grown cryptography.
- Keep plaintext and decryption keys on authorized clients.
- Encrypt attachments before upload.
- Verify device identities and support revocation.
- Minimize metadata and retention.
- Conduct threat modeling and independent review before production.
