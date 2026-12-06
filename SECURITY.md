# Security Policy

## Reporting a Vulnerability

If you find a security vulnerability, exposed credential, or privacy issue in **Matsya**, please report it privately rather than opening a public GitHub issue:

- **Email:** [security@matsya.app](mailto:security@matsya.app)
- **Subject:** `[Security] Brief description`

Please include clear reproduction steps and the affected endpoint or component. Do **not** include live user passwords, OTP codes, or third-party API keys in public issue trackers or screenshots.

## Responsible Disclosure

- Test only against your own test account. Do not access, modify, or delete other users' data.
- Avoid automated brute-force loops, denial-of-service traffic, spam, or phishing payloads against production services (`matsya.app` / `api.matsya.app`).
- We aim to acknowledge valid reports within 48 hours and remediate confirmed issues promptly.
- **No bug bounty:** Matsya is an open coastal-safety project and does not offer monetary bug bounties or paid rewards.

## Security Practices

- Passwords are salted and hashed with bcrypt; OTPs, password-reset tokens, and refresh tokens are stored strictly as keyed SHA-256 HMAC digests.
- Active sessions are server-revocable `device_sessions` records capped per user, with idle expiry, single-use refresh rotation, and `HttpOnly; Secure; SameSite=Lax` cookies.
- Production secrets are provided exclusively via environment variables and never committed to Git.
- Public registration always assigns the lowest-privilege `USER` role; Admin (`/admin`) and Officer (`/officer`) portals enforce backend role-based access control and separate rate limits.
