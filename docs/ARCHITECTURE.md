# HAVEN Architecture (initial proposal)

The client is the cryptographic trust boundary. Clients encrypt before sending and decrypt only after receiving. Workers route authenticated ciphertext; storage holds ciphertext and the minimum required metadata. Durable Objects coordinate live connections; D1 stores carefully minimized account/device/message-envelope metadata; R2 stores encrypted attachment blobs.

M0 intentionally contains no production bindings or deployment configuration. New Cloudflare projects should follow the current `cf` CLI workflow rather than assuming Wrangler configuration. Confirm current product limits, pricing, availability and binding setup before provisioning resources.

Multi-device E2EE is a protocol-level design problem, not merely copying a user's private key to each device. Each device needs an authenticated identity and a defined secure device-addition, verification, revocation and recovery flow.

Calls require a separate media threat model. WebRTC transport encryption alone does not automatically provide the desired end-to-end identity guarantees in every topology; evaluate peer-to-peer and SFU designs before selecting infrastructure.
