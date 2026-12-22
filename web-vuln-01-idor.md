# Web Vuln 01 — IDOR (User ID Controlled by Request Parameter)

#websecurity #portswigger #idor #access-control #cwe-639

## Lab
- **Platform:** PortSwigger Web Security Academy
- **Lab:** User ID controlled by request parameter
- **Category:** Access Control Vulnerabilities (IDOR)
- **Severity:** High

## What the bug is
The application authenticates the user, but accesses account data using a user-controlled `id` parameter in the URL without checking whether the logged-in user is authorized to view that object.

## Exploitation Steps
1. Logged in as `wiener:peter`.
2. Account page loaded at:
   ```text
   /my-account?id=wiener
   ```
3. Changed the parameter to:
   ```text
   /my-account?id=carlos
   ```
4. The server returned Carlos's account page including his API key → lab marked **Solved**.

## Impact
- Any authenticated user can access/modify other users' private data (API keys, PII, account settings).
- Could lead to account takeover or data leakage.

## Root Cause
Missing server-side authorization check on object access; reliance on a client-supplied user ID.

## Remediation
- Enforce authorization server-side: verify session user owns the requested object.
- Use unpredictable identifiers (UUIDs) instead of usernames/sequential IDs.
- Deny by default; log and alert on access-control failures.

## CWE / MITRE
- **CWE-639** — Authorization Bypass Through User-Controlled Key
- **T1190** — Exploit Public-Facing Application (web access control)
