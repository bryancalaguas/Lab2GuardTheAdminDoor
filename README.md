# SIA01 Lab 2: University Admin Authentication

PHP 8.1+ and MySQL admin portal with signup, login, logout, forgot password and
one-time reset. Synthetic data only (addresses end in `@university.example`).

## Setup

1. Start MySQL (XAMPP Control Panel -> Start next to MySQL).
2. Create the database once:

   ```
   mysql -u root -p -e "CREATE DATABASE sia01_admin CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
   ```

3. From this folder, start the server:

   ```
   php -S 127.0.0.1:8080
   ```

4. Open http://127.0.0.1:8080/ . Tables are created from `schema.sql` on the first request.

Defaults: host 127.0.0.1, database `sia01_admin`, user `root`, empty password.
Override with `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASS`.
To reset the demo, drop and recreate the database.

## Automated tests

```
php tests/run.php
```

Runs 16 unit tests against in-memory SQLite. Ends with `All 16 tests passed.` and exit code 0.

## Security features

- `password_hash()` / `password_verify()`; prepared statements everywhere
- CSRF token on every POST (HTTP 419 on failure); `session_regenerate_id(true)` on login
- Generic login error for unknown email and wrong password
- Reset tokens: 32 random bytes, only the SHA-256 hash stored, 30-minute expiry, single use inside a transaction
- Audit log with no passwords or raw tokens

## Known limitations

- No rate limiting on login or forgot-password.
- Teaching mode shows the reset link on the page; production must email it.
