<?php
declare(strict_types=1);

/**
 * Create a new admin account and record the signup event.
 *
 * @throws InvalidArgumentException when the email or password fails validation
 * @throws DomainException when the email is already registered
 */
function create_admin(PDO $pdo, string $email, string $password): int
{
    $email = normalise_email($email);

    if (($problem = email_problem($email)) !== null) {
        throw new InvalidArgumentException($problem);
    }
    if (($problem = password_problem($password)) !== null) {
        throw new InvalidArgumentException($problem);
    }

    try {
        $stmt = $pdo->prepare(
            'INSERT INTO admins (email, password_hash, created_at) VALUES (?, ?, ?)'
        );
        $stmt->execute([
            $email,
            password_hash($password, PASSWORD_DEFAULT),
            gmdate('Y-m-d H:i:s'),
        ]);
    } catch (PDOException $exception) {
        if ($exception->getCode() === '23000') {
            throw new DomainException('That address is already registered. Try logging in or resetting the password.');
        }
        throw $exception;
    }

    $id = (int) $pdo->lastInsertId();
    audit($pdo, 'admin_signup', $email, 'account created');
    return $id;
}

/**
 * Verify credentials, update the last login time and record the result.
 */
function verify_credentials(PDO $pdo, string $email, string $password): ?array
{
    $email = normalise_email($email);

    $stmt = $pdo->prepare('SELECT id, email, password_hash FROM admins WHERE email = ?');
    $stmt->execute([$email]);
    $admin = $stmt->fetch();

    if ($admin === false || !password_verify($password, $admin['password_hash'])) {
        audit($pdo, 'login_failure', $email, 'invalid email or password');
        return null;
    }

    $update = $pdo->prepare('UPDATE admins SET last_login_at = ? WHERE id = ?');
    $update->execute([gmdate('Y-m-d H:i:s'), $admin['id']]);
    audit($pdo, 'login_success', $admin['email'], 'session started');

    return ['id' => (int) $admin['id'], 'email' => $admin['email']];
}

/**
 * Issue a one-time reset token for an existing admin. Returns the raw token,
 * or null when the address is unknown. Only the SHA-256 hash is stored.
 */
function issue_reset_token(PDO $pdo, string $email): ?string
{
    $email = normalise_email($email);

    $stmt = $pdo->prepare('SELECT id, email FROM admins WHERE email = ?');
    $stmt->execute([$email]);
    $admin = $stmt->fetch();
    if ($admin === false) {
        return null;
    }

    $token = bin2hex(random_bytes(32));
    $tokenHash = hash('sha256', $token);
    $now = gmdate('Y-m-d H:i:s');
    $expires = gmdate('Y-m-d H:i:s', time() + RESET_TTL_MINUTES * 60);

    $insert = $pdo->prepare(
        'INSERT INTO password_resets (admin_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)'
    );
    $insert->execute([$admin['id'], $tokenHash, $expires, $now]);
    audit($pdo, 'reset_requested', $admin['email'], 'one-time link generated');

    return $token;
}

/**
 * Consume a valid, unexpired, unused reset token and set a new password.
 *
 * @throws InvalidArgumentException when the new password fails validation
 * @throws DomainException when the token is invalid, expired or already used
 */
function reset_password_with_token(PDO $pdo, string $token, string $newPassword): void
{
    if (($problem = password_problem($newPassword)) !== null) {
        throw new InvalidArgumentException($problem);
    }
    if ($token === '') {
        throw new DomainException('This reset link is invalid or has expired.');
    }

    $tokenHash = hash('sha256', $token);
    $now = gmdate('Y-m-d H:i:s');
    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare(
            "SELECT pr.id, pr.admin_id, a.email
             FROM password_resets pr
             JOIN admins a ON a.id = pr.admin_id
             WHERE pr.token_hash = ? AND pr.used_at IS NULL AND pr.expires_at > ?"
        );
        $stmt->execute([$tokenHash, $now]);
        $reset = $stmt->fetch();

        if ($reset === false) {
            $pdo->rollBack();
            throw new DomainException('This reset link is invalid or has expired.');
        }

        $update = $pdo->prepare('UPDATE admins SET password_hash = ? WHERE id = ?');
        $update->execute([password_hash($newPassword, PASSWORD_DEFAULT), $reset['admin_id']]);

        $mark = $pdo->prepare('UPDATE password_resets SET used_at = ? WHERE id = ?');
        $mark->execute([$now, $reset['id']]);

        $pdo->commit();
    } catch (Throwable $exception) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $exception;
    }

    audit($pdo, 'reset_completed', $reset['email'], 'password changed with one-time token');
}
