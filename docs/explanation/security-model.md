# Security model

## Transport TLS

rustls with optional post-quantum ML-KEM (`OPENTUN_POST_QUANTUM=1`), CA pinning,
cert resolver with disk hot-reload, and rotatable mTLS client certs.

## Registration auth

Argon2id PHC / constant-time verification (`verify_secret_auto`), empty allowlist
fails closed, per-tenant hostname ownership isolation.

## Eyeball zero-trust

`PolicyEngine` runs `JwtPolicy` (HS256/RSA/EC/EdDSA) plus `PolicyHook`s and logs
`policy_allow`/`policy_deny` to the audit log.

## Resilience

Circuit breaker + jittered backoff on origin connections; `StreamLimiter`/`BackpressureGuard`
on edge and origin returning 503 when saturated; graceful drain + cordon.

## Audit

Centralized `AuditLog` (in-memory or file-backed) exposed via `/admin/audit`.
