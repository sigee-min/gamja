//! Deterministic security regression tests for GitHub issue #615 (Phase 5):
//! A1 lifecycle/directory authz, A2 device approval + atomic grant consumption,
//! A3 Vault bearer `aud` + IAM trust-policy boundary, A4 WebAuthn replay protection,
//! A5 authenticated email verification + SSRF/SMTP bounds, A7 Argon2 pool isolation & throttling.

