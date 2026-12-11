# MiniPAM (MVP)

A small privileged-access vault: encrypted secrets, approval-based checkout, MFA, tamper-evident audit log.

## Run
    pip install -r requirements.txt
    python pam.py init      # sets unseal passphrase + admin password, prints admin MFA secret
    python pam.py serve     # open http://127.0.0.1:8000

1. Add the printed MFA secret to Google Authenticator/Authy.
2. Open the UI, enter the unseal passphrase, then log in as `admin`.
3. Admin adds secrets and users (each new user gets an MFA secret to share with them).
4. A user requests access with a reason -> an approver/admin approves -> user reveals the password until the time expires.

## Security design
- Envelope encryption: each secret has its own AES-256-GCM key (DEK); DEKs are wrapped by a master key.
- Master key is wrapped by a scrypt-derived key from the unseal passphrase and lives in memory only while unsealed.
- Passwords hashed with scrypt; TOTP MFA required at login; lockout after 5 failures; sessions expire in 1 hour.
- Roles: admin / approver / user. Nobody can approve their own request.
- Audit log is hash-chained (/api/audit/verify detects edits or deletions).
- Secret values are never returned by list endpoints; every reveal is logged.

## NOT yet production-ready (roadmap)
- Run behind HTTPS (nginx/Caddy). Never expose plain HTTP.
- Master key in HSM/cloud KMS instead of passphrase; Shamir split unseal.
- Automatic password rotation connectors (SSH, Windows, PostgreSQL, MySQL).
- SSH/RDP session proxy and recording (e.g. Apache Guacamole).
- SSO (SAML/OIDC), PostgreSQL, high availability and backups.
- CSRF/rate limiting at proxy level, independent penetration test before real use.
