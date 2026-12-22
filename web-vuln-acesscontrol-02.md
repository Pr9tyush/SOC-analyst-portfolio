# Unprotected Admin Functionality — PortSwigger Lab

**Category:** Access Control
**Severity:** High

## Steps
1. Checked `/robots.txt` → found `Disallow: /administrator`.
2. Navigated to `/administrator` without authentication.
3. Admin panel loaded → deleted user `carlos`.

## Impact
Unauthenticated access to admin functions → full application compromise.

## Fix
- Require authentication/authorization on all admin routes.
- Do not expose admin paths in `robots.txt`.
