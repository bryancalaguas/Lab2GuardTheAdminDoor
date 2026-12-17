<?php
declare(strict_types=1);

const ALLOWED_DOMAIN = 'university.example';
const RESET_TTL_MINUTES = 30;

function start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    session_set_cookie_params([
        'httponly' => true,
        'samesite' => 'Lax',
        'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    ]);
    session_start();
}

function h(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf" value="' . h(csrf_token()) . '">';
}

function verify_csrf(): void
{
    $sent = (string) ($_POST['csrf'] ?? '');
    if ($sent === '' || !hash_equals(csrf_token(), $sent)) {
        http_response_code(419);
        exit('Request rejected: invalid or missing security token. Go back and reload the form.');
    }
}

function redirect(string $path): never
{
    header('Location: ' . $path);
    exit;
}

function flash(string $key, string $message): void
{
    $_SESSION['flash'][$key] = $message;
}

function flash_get(string $key): ?string
{
    $message = $_SESSION['flash'][$key] ?? null;
    unset($_SESSION['flash'][$key]);
    return $message;
}

function current_admin(): ?array
{
    return $_SESSION['admin'] ?? null;
}

function require_admin(): array
{
    $admin = current_admin();
    if ($admin === null) {
        flash('error', 'Please log in to open the admin page.');
        redirect('login.php');
    }
    return $admin;
}

function client_ip(): string
{
    return (string) ($_SERVER['REMOTE_ADDR'] ?? 'local');
}

function audit(PDO $pdo, string $event, ?string $actor = null, string $detail = ''): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO audit_log (event, actor, ip, created_at, detail) VALUES (?, ?, ?, ?, ?)'
    );
    $stmt->execute([$event, $actor, client_ip(), gmdate('Y-m-d H:i:s'), $detail]);
}

function password_problem(string $password): ?string
{
    if (strlen($password) < 12) {
        return 'Use at least 12 characters.';
    }
    if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/\d/', $password)) {
        return 'Include at least one letter and one digit.';
    }
    return null;
}

function normalise_email(string $email): string
{
    return strtolower(trim($email));
}

function email_problem(string $email): ?string
{
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return 'Enter a valid email address.';
    }
    if (!str_ends_with($email, '@' . ALLOWED_DOMAIN)) {
        return 'Use a university admin address ending in @' . ALLOWED_DOMAIN . '.';
    }
    return null;
}
