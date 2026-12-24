# HAVEN — Product Requirements Document v1.0

**Status:** Approved for M0 planning  
**Product:** Private cross-platform messenger  
**Platforms:** Web, Android, desktop  
**Users:** Exactly two account identities; multiple authorized devices per account  
**Hosting:** Cloudflare  
**Visual identity:** Dark premium  

## Vision
HAVEN is a private communication platform for two authorized people, providing dependable communication across their authorized devices with end-to-end encryption as a foundational requirement.

## Objectives
- Exactly two account identities, enforced server-side.
- Multiple independently authorized devices per account.
- End-to-end encrypted messages and attachments.
- Real-time and offline message delivery.
- Audio/video calling.
- Device verification, revocation and secure recovery.
- Minimize server-visible metadata.

## Functional requirements
1. Secure authentication and device authorization.
2. Real-time text messaging, replies, edits, deletion and reactions.
3. Offline delivery, acknowledgements and duplicate handling.
4. Encrypted image, video, audio and document attachments.
5. Voice messages.
6. One-to-one audio and video calls.
7. Multi-device synchronization without server-side plaintext.
8. Privacy-preserving notifications.
9. Disappearing messages and optional encrypted backups.

## Security requirements
- Use an established, reviewed E2EE protocol; do not invent cryptography.
- Generate and protect identity keys on client devices.
- Keep message decryption keys off the backend.
- Require authenticated device identities and explicit device verification.
- Support forward secrecy and post-compromise recovery as provided by the selected protocol.
- Encrypt local message data and attachments.
- Support device revocation and recovery without silent server impersonation.
- Minimize metadata collection and retention.
- Obtain independent security review before production release.

## Proposed stack
React, TypeScript, Vite, pnpm workspaces, Tauri 2 (platform compatibility validation required), Cloudflare Workers, Durable Objects, D1, R2 and WebRTC. Cryptographic library selection is deferred to M2 after compatibility, licensing and maintenance review.

## Design
Dark premium identity using deep navy/charcoal surfaces, restrained accents, accessible contrast, responsive layouts and consistent web/mobile/desktop behavior.

## Non-goals
Public registration, public discovery, groups, channels, social feeds, advertising and more than two account identities.

## Milestones
M0 Foundation; M1 Identity; M2 Cryptography; M3 Messaging; M4 Multimedia; M5 Advanced messaging; M6 Calls; M7 Cross-platform integration; M8 Security/reliability; M9 Production release.

## Production acceptance
Both accounts and authorized devices operate across supported platforms; unauthorized identities/devices are rejected; plaintext never reaches server storage; encrypted messaging, attachments, revocation, offline delivery, backup/recovery and calling are tested; independent security findings are resolved.
