# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories ("Report a vulnerability" tab on this repository). We review all reports within 48 hours.

## Security Design Invariants

- Zero telemetry or outbound phone-home traffic.
- Strict localhost-only bindings (`127.0.0.1`) with DNS-rebinding `Host` checks and `Origin` / `Sec-Fetch-Site` CSRF protection where local UI endpoints exist.
- Unprivileged user-space execution (no kernel drivers or mandatory UAC elevation).
