# A01:2025 — Broken Access Control (Horizontal Privilege Escalation / IDOR)

## 1. Overview

**Broken Access Control** remains **#1** in the **OWASP Top 10:2025** edition (and now also encompasses Server-Side Request Forgery, which was previously `A10:2021`). It happens whenever an application verifies *who* a user is (authentication) or relies on client-supplied parameters, without enforcing *what* that user is actually permitted to access (authorization).

In this **Insecure Direct Object Reference (IDOR)** scenario, a logged-in user can view another user's private account details and API key simply by modifying a URL query parameter.

## 2. Lab Reference

- **Platform:** PortSwigger Web Security Academy
- **Lab:** [User ID controlled by request parameter](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter)
- **Difficulty:** Apprentice
- **Credentials Provided:** `wiener:peter` (standard user)
- **Vulnerability Type:** Horizontal privilege escalation (IDOR)

## 3. Vulnerability & Reproduction Steps

1. Logged in using the standard account credentials (`wiener:peter`).
2. Navigated to the **My account** page and observed the user identifier directly inside the URL:
   ```http
   GET /my-account?id=wiener HTTP/1.1
   ```
3. Replaced the `id` query parameter with the target username (either directly in the browser address bar or inside Burp Suite Repeater):
   ```http
   GET /my-account?id=carlos HTTP/1.1
   ```
4. The server returned `carlos`'s private account page—exposing his API key—without verifying that the authenticated session belonged to `carlos`.

### Why It Works

The backend trusted the client-controlled `id` query parameter as the source of truth for which profile to fetch, instead of reading the authenticated user's identity from the server-side session.

## 4. Vulnerable vs. Secure Code (Python / SQLite)

**Vulnerable (trusts client-supplied `id` without authorization check):**

```python
def get_account_vulnerable(conn, request_user_id: str):
    return conn.execute(
        "SELECT id, username, api_key FROM users WHERE id = ?",
        (request_user_id,),
    ).fetchone()
```

**Secure (enforces server-side session identity & ownership):**

```python
def get_account_secure(conn, session_user_id: str, requested_id: str):
    # Deny by default if the client asks for a different user's record
    if requested_id != session_user_id:
        raise PermissionError("Forbidden: cannot access another user's account")

    return conn.execute(
        "SELECT id, username, api_key FROM users WHERE id = ?",
        (session_user_id,),
    ).fetchone()
```

Even cleaner: omit `id` from `/my-account` requests altogether and always query directly using `session["user_id"]` stored server-side.

## 5. Mitigation Checklist

- Enforce **server-side authorization** on every endpoint and database lookup (never rely on hiding links or front-end JavaScript).
- Derive the acting user's identity from a verified server-side session or signed token—never from a URL parameter, hidden form field, or client-editable cookie.
- Deny access by default unless explicitly permitted.
- Use non-sequential identifiers (such as UUIDs) as defense in depth—remembering that unpredictable IDs alone do **not** replace real authorization checks.
- Log and alert on repeated authorization failures (e.g., `403 Forbidden` spikes).

## 6. References

- [OWASP Top 10:2025 — A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)
- [PortSwigger Web Security Academy — Access Control Lab](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter)
