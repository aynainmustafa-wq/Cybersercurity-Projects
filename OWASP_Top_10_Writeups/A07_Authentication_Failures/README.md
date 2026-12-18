# A07:2025 — Authentication Failures (Username Enumeration & Brute Force)

## 1. Overview

Authentication failures let attackers confirm valid accounts, brute-force weak passwords, or abuse exposed default credentials. When a login form leaks *why* an attempt failed—for example, returning `"Invalid username"` versus `"Incorrect password"`—it cuts an attacker's guessing effort dramatically by letting them enumerate real usernames before launching targeted password attacks.

## 2. Lab Reference

- **Platform:** PortSwigger Web Security Academy
- **Lab:** [Username enumeration via different responses](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses)
- **Difficulty:** Apprentice
- **Tools:** Burp Suite Proxy & Intruder (Community Edition)
- **Vulnerability Type:** Username enumeration enabling targeted password brute-forcing

## 3. Vulnerability & Reproduction Steps

1. Intercepted a failed login attempt (`POST /login`) in Burp Suite Proxy (**HTTP history**) and sent it to **Burp Intruder**.
2. **Phase 1 — Enumerate a valid username:**
   - Set the attack type to **Sniper**.
   - Placed the payload marker (`§...§`) on the `username` parameter while keeping `password` fixed to any dummy value.
   - Loaded the lab's candidate username list and launched the attack.
   - Sorted results by the **Length** column: one response stood out with a different length, revealing `"Incorrect password"` instead of `"Invalid username"`.
3. **Phase 2 — Brute-force that user's password:**
   - Cleared the old marker, inserted the discovered username, and placed the payload marker on the `password` parameter.
   - Loaded the lab's candidate password list and ran a second **Sniper** attack.
   - Monitored the **Status** column: failed attempts returned `200`, while the valid password returned a **`302` redirect** to the account page.
4. Logged in with the discovered username/password pair to access the account.

### Why Splitting the Attack Matters

Instead of testing every username × password pair at once (which creates noisy traffic like `100 × 100 = 10,000` requests), enumerating the username first cuts the total requests down to roughly `100 + 100 = 200`—far quieter and faster against unprotected login endpoints.

## 4. Vulnerable vs. Secure Code (Python)

**Vulnerable (distinct error messages leak valid accounts, no rate limit):**

```python
def authenticate_vulnerable(user_db: dict[str, str], username: str, password: str) -> str:
    if username not in user_db:
        return "Invalid username"           # Reveals account does not exist
    if user_db[username] != password:
        return "Incorrect password"         # Confirms valid username!
    return "Login successful"
```

**Secure (generic error message, rate limiting check, safe comparison):**

```python
import hmac

DUMMY_HASH = "0" * 64  # Placeholder digest matching stored hash format

def authenticate_secure(
    user_db: dict[str, str],
    rate_limiter,
    client_ip: str,
    username: str,
    candidate_hash: str,
) -> str:
    if rate_limiter.is_blocked(client_ip):
        return "Too many login attempts. Please try again later."

    stored_hash = user_db.get(username, DUMMY_HASH)
    matches = (username in user_db) and hmac.compare_digest(stored_hash, candidate_hash)

    if not matches:
        rate_limiter.record_failure(client_ip)
        return "Invalid username or password."  # Identical response either way

    rate_limiter.reset(client_ip)
    return "Login successful"
```

*(Combine this with salted slow password hashing such as Argon2 or bcrypt so timing and stored-credential exposure are both minimized.)*

## 5. Mitigation Checklist

- Return **identical, generic error messages** (`"Invalid username or password."`) and consistent HTTP responses regardless of whether the username or password failed.
- Apply **rate limiting / progressive delays** on login endpoints to slow automated brute-force and credential stuffing.
- Enforce **multi-factor authentication (MFA)** on privileged and sensitive accounts.
- Eliminate default or weak credentials (`admin:admin`, `root:toor`, `pi:raspberry`) and screen new passwords against breached-password lists.
- Monitor failed login patterns to catch automated guessing early.

## 6. Connection to Portfolio Projects

This category ties directly to my [Low-Interaction Honeypot + TTP Dashboard](../../Low_Interaction_Honeypot), which simulates an exposed SSH login to capture and classify brute-force guessing (`T1110`, `T1110.001`) and default-account login probes (`T1078.001`) in real time.

## 7. References

- [OWASP Top 10:2025 — A07 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/)
- [PortSwigger Web Security Academy — Username Enumeration Lab](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses)
