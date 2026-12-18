# A05:2025 — Injection (SQL Injection Login Bypass)

## 1. Overview

Injection flaws occur when untrusted user input is passed directly into an interpreter (such as a SQL engine or OS shell) and executed as part of the command rather than treated purely as data. In a login form, SQL injection can alter the query's logic and allow an attacker to authenticate as an administrator without knowing the password.

## 2. Lab Reference

- **Platform:** PortSwigger Web Security Academy
- **Lab:** [SQL injection vulnerability allowing login bypass](https://portswigger.net/web-security/sql-injection/lab-login-bypass)
- **Difficulty:** Apprentice
- **Vulnerability Type:** Authentication bypass via SQL Injection (`WHERE` clause logic manipulation)

## 3. Vulnerability & Reproduction Steps

1. Opened the lab's **My account** login page, which accepts a username and password.
2. Entered the following payload in the **Username** field, along with any password (or a blank password):
   ```text
   administrator'--
   ```
3. Submitted the login form and gained direct access to the `administrator` account.

### Why It Works

Suppose the backend concatenates raw input into a SQL string:

```sql
SELECT * FROM users WHERE username = 'administrator'--' AND password = ''
```

- The single quote (`'`) closes the `username` string literal early.
- The double hyphen (`--`) starts a SQL comment, causing the database to ignore the `AND password = '...'` check entirely.
- The query returns the `administrator` row regardless of the password submitted.

## 4. Vulnerable vs. Secure Code (Python / SQLite)

**Vulnerable (string interpolation):**

```python
import sqlite3

def login_vulnerable(conn: sqlite3.Connection, username: str, password_hash: str):
    query = f"SELECT id, username FROM users WHERE username = '{username}' AND password_hash = '{password_hash}'"
    return conn.execute(query).fetchone()
```

**Secure (parameterized query):**

```python
import hmac
import sqlite3

def login_secure(conn: sqlite3.Connection, username: str, candidate_hash: str):
    row = conn.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row is None:
        return None
    if hmac.compare_digest(row[2], candidate_hash):
        return (row[0], row[1])
    return None
```

*(In production systems, store password hashes generated with a slow, salted algorithm such as Argon2 or bcrypt rather than fast digests—see `A04:2025 — Cryptographic Failures`.)*

## 5. Mitigation Checklist

- Always separate data from code using **parameterized queries / prepared statements** (`?` placeholders in SQLite, `%s` in MySQL/PostgreSQL) or safe ORM methods.
- Avoid dynamic string concatenation even inside stored procedures.
- Apply allow-list input validation where values must match a fixed format (never relying on validation alone as the primary SQLi defense).
- Run database accounts with **least privilege** so a compromised query cannot drop tables or read unrelated schemas.

## 6. Connection to Portfolio Projects

This same parameterization principle applies to desktop tools backed by local databases—including the SQLite baseline storage used in my [File Integrity Monitor (FIM)](../../FIM%20Code), where file paths from disk must always be bound as query parameters rather than formatted into SQL strings.

## 7. References

- [OWASP Top 10:2025 — A05 Injection](https://top10.owasp.org/2025/A05_2025-Injection/)
- [PortSwigger Web Security Academy — SQL Injection](https://portswigger.net/web-security/sql-injection)
