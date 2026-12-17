<?php
declare(strict_types=1);

/**
 * Dependency-free unit tests for the Lab 2 admin authentication service.
 * Run from the starter directory: php tests/run.php
 * Exit code 0 means every test passed.
 */

require __DIR__ . '/../helpers.php';
require __DIR__ . '/../auth.php';

$passed = 0;
$failed = 0;

function test_db(): PDO
{
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('PRAGMA foreign_keys = ON');
    $pdo->exec(file_get_contents(__DIR__ . '/schema.sqlite.sql'));
    return $pdo;
}

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function same(mixed $expected, mixed $actual, string $message): void
{
    if ($expected !== $actual) {
        throw new RuntimeException($message . ' (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ')');
    }
}

function contains(string $needle, string $haystack, string $message): void
{
    if (!str_contains($haystack, $needle)) {
        throw new RuntimeException($message);
    }
}

function expect_exception(string $class, callable $callable, string $message): void
{
    try {
        $callable();
    } catch (Throwable $exception) {
        if ($exception instanceof $class) {
            return;
        }
        throw new RuntimeException($message . ' (got ' . get_class($exception) . ': ' . $exception->getMessage() . ')');
    }
    throw new RuntimeException($message . ' (nothing was thrown)');
}

function run_test(string $name, callable $test): void
{
    global $passed, $failed;
    try {
        $test();
        $passed++;
        echo "PASS  {$name}\n";
    } catch (Throwable $exception) {
        $failed++;
        echo "FAIL  {$name}\n      {$exception->getMessage()}\n";
    }
}

run_test('email validation accepts the synthetic university domain', function (): void {
    same(null, email_problem('admin@university.example'), 'valid email should pass');
    check(email_problem('admin@other.example') !== null, 'wrong domain should be rejected');
    check(email_problem('not-an-email') !== null, 'malformed email should be rejected');
});

run_test('password policy requires 12 characters and a letter plus a digit', function (): void {
    check(password_problem('short1') !== null, 'short password should be rejected');
    check(password_problem('alllettersandmore') !== null, 'password without a digit should be rejected');
    check(password_problem('1234567890123') !== null, 'password without a letter should be rejected');
    same(null, password_problem('StrongPass123!'), 'strong password should pass');
});

run_test('email normalisation trims and lowercases', function (): void {
    same('admin@university.example', normalise_email(' Admin@University.Example '), 'email should be normalised');
});

run_test('signup stores a password hash and an audit event', function (): void {
    $pdo = test_db();
    $id = create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    check($id > 0, 'admin id should be positive');

    $admin = $pdo->query('SELECT * FROM admins')->fetch();
    same('admin@university.example', $admin['email'], 'stored email should be normalised');
    check($admin['password_hash'] !== 'StrongPass123!', 'password must not be stored as plaintext');
    check(password_verify('StrongPass123!', $admin['password_hash']), 'stored hash should verify the password');

    $event = $pdo->query("SELECT event FROM audit_log WHERE event = 'admin_signup'")->fetch();
    check($event !== false, 'signup audit event should exist');
});

run_test('duplicate signup is rejected and keeps one admin', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    expect_exception(DomainException::class, function () use ($pdo): void {
        create_admin($pdo, 'ADMIN@university.example', 'AnotherPass456!');
    }, 'duplicate email should throw DomainException');
    same(1, (int) $pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn(), 'only one admin should exist');
});

run_test('invalid signup does not create an admin', function (): void {
    $pdo = test_db();
    expect_exception(InvalidArgumentException::class, function () use ($pdo): void {
        create_admin($pdo, 'admin@other.example', 'StrongPass123!');
    }, 'wrong domain should throw InvalidArgumentException');
    expect_exception(InvalidArgumentException::class, function () use ($pdo): void {
        create_admin($pdo, 'admin@university.example', 'weak');
    }, 'weak password should throw InvalidArgumentException');
    same(0, (int) $pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn(), 'no admin should exist');
});

run_test('valid login returns the admin and records success', function (): void {
    $pdo = test_db();
    $id = create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $admin = verify_credentials($pdo, 'admin@university.example', 'StrongPass123!');
    check($admin !== null, 'login should succeed');
    same($id, $admin['id'], 'returned admin id should match');
    same('admin@university.example', $admin['email'], 'returned email should match');

    $row = $pdo->query('SELECT last_login_at FROM admins WHERE id = ' . $id)->fetch();
    check($row['last_login_at'] !== null, 'last_login_at should be recorded');
    same(1, (int) $pdo->query("SELECT COUNT(*) FROM audit_log WHERE event = 'login_success'")->fetchColumn(), 'one login success event expected');
});

run_test('wrong password and unknown email behave the same', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    same(null, verify_credentials($pdo, 'admin@university.example', 'WrongPass123!'), 'wrong password should fail');
    same(null, verify_credentials($pdo, 'nobody@university.example', 'StrongPass123!'), 'unknown email should fail');
    same(2, (int) $pdo->query("SELECT COUNT(*) FROM audit_log WHERE event = 'login_failure'")->fetchColumn(), 'two failure events expected');
});

run_test('reset token is stored as a hash with an expiry', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check(is_string($token) && strlen($token) === 64, 'token should be a 64-character hex string');

    $row = $pdo->query('SELECT * FROM password_resets')->fetch();
    check($row !== false, 'reset row should exist');
    same(hash('sha256', $token), $row['token_hash'], 'stored hash should match the token hash');
    check($row['token_hash'] !== $token, 'raw token must not be stored');
    same(null, $row['used_at'], 'new token should be unused');
    check(strtotime($row['expires_at'] . ' UTC') > time() + 60, 'token should expire in the future');
});

run_test('unknown email gets no reset token', function (): void {
    $pdo = test_db();
    same(null, issue_reset_token($pdo, 'nobody@university.example'), 'unknown email should return null');
    same(0, (int) $pdo->query('SELECT COUNT(*) FROM password_resets')->fetchColumn(), 'no reset row should be created');
});

run_test('valid reset changes the password, marks the token used and records an audit event', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');

    reset_password_with_token($pdo, $token, 'NewStrongPass456!');

    check(verify_credentials($pdo, 'admin@university.example', 'NewStrongPass456!') !== null, 'new password should work');
    same(null, verify_credentials($pdo, 'admin@university.example', 'StrongPass123!'), 'old password should fail');
    $row = $pdo->query('SELECT used_at FROM password_resets')->fetch();
    check($row['used_at'] !== null, 'token should be marked used');
    same(1, (int) $pdo->query("SELECT COUNT(*) FROM audit_log WHERE event = 'reset_completed'")->fetchColumn(), 'reset completion should be audited');
});

run_test('a used reset token cannot be reused', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');

    reset_password_with_token($pdo, $token, 'NewStrongPass456!');
    expect_exception(DomainException::class, function () use ($pdo, $token): void {
        reset_password_with_token($pdo, $token, 'AnotherPass789!');
    }, 'reused token should throw DomainException');
    check(verify_credentials($pdo, 'admin@university.example', 'NewStrongPass456!') !== null, 'password should remain the first new password');
});

run_test('a weak new password is rejected and the token stays unused', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');

    expect_exception(InvalidArgumentException::class, function () use ($pdo, $token): void {
        reset_password_with_token($pdo, $token, 'weak');
    }, 'weak password should throw InvalidArgumentException');
    $row = $pdo->query('SELECT used_at FROM password_resets')->fetch();
    same(null, $row['used_at'], 'token should remain unused');
});

run_test('an expired reset token is rejected', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');

    $past = gmdate('Y-m-d H:i:s', time() - 60);
    $stmt = $pdo->prepare('UPDATE password_resets SET expires_at = ?');
    $stmt->execute([$past]);

    expect_exception(DomainException::class, function () use ($pdo, $token): void {
        reset_password_with_token($pdo, $token, 'NewStrongPass456!');
    }, 'expired token should throw DomainException');
});

run_test('a wrong reset token is rejected', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    expect_exception(DomainException::class, function () use ($pdo): void {
        reset_password_with_token($pdo, str_repeat('0', 64), 'NewStrongPass456!');
    }, 'wrong token should throw DomainException');
});

run_test('audit log never contains passwords or raw reset tokens', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    verify_credentials($pdo, 'admin@university.example', 'StrongPass123!');
    verify_credentials($pdo, 'admin@university.example', 'WrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');
    reset_password_with_token($pdo, $token, 'NewStrongPass456!');

    $rows = $pdo->query('SELECT event, actor, detail FROM audit_log')->fetchAll();
    $log = json_encode($rows, JSON_THROW_ON_ERROR);
    foreach (['StrongPass123!', 'NewStrongPass456!', 'WrongPass123!', $token] as $secret) {
        check(!str_contains($log, $secret), 'audit log must not contain a password or raw token');
    }
});

echo "\n";
if ($failed > 0) {
    echo "{$failed} test(s) failed; {$passed} passed.\n";
    exit(1);
}

echo "All {$passed} tests passed.\n";
exit(0);
