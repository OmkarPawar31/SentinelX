# Threat model (STRIDE, brief - M0)

| Component | Spoofing | Tampering | Repudiation | Info disclosure | DoS | Elevation |
|---|---|---|---|---|---|---|
| Agent (M1) | X-Agent-Key (hashed at rest); inactive keys rejected | HTTPS + body limits | audit on key failures | key never logged | rate/size limits | agent role only |
| API | Argon2id + JWT cookie; lockout | Pydantic validation, no $-filters, safe YAML | audit_log for auth/changes | generic errors, no stack traces, secrets from env | login rate limit, body/queue limits | RBAC dependency per route |
| MongoDB | auth on, app user readWrite-only | schema validators + typed repos | audit_log collection | not published beyond backend net | TTL/indexed queries, capped results | least-privilege DB user |
| Dashboard | HttpOnly SameSite Strict cookie | CSRF Origin+custom header | server-side audit | no secrets in browser; render as text | polling interval fixed | role-gated UI/API |

Notes: no runtime third-party calls; log content treated as attacker-controlled; v1.1 non-goals exclude active response/scanning.
