<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

$message = null;
$localLink = null;
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $email = normalise_email((string) ($_POST['email'] ?? ''));
    $message = 'If an account exists for that address, a password reset link has been generated.';

    $token = issue_reset_token($pdo, $email);

    // TEACHING FIXTURE ONLY: there is no mail server. In production, email
    // the link and never display or log the raw token.
    if ($token !== null) {
        $localLink = 'reset.php?token=' . rawurlencode($token);
    }
}

page_header('Forgot password');
?>
<h1>Reset your password</h1>
<form method="post" action="forgot.php" class="card">
    <?= csrf_field() ?>
    <label>Admin email
        <input type="email" name="email" value="<?= h($email) ?>" required autocomplete="username">
    </label>
    <button type="submit">Generate reset link</button>
</form>

<?php if ($message !== null): ?>
    <p class="flash notice"><?= h($message) ?></p>
<?php endif; ?>
<?php if ($localLink !== null): ?>
    <div class="flash notice">
        <strong>Teaching mode:</strong> no email was sent and the token is not written to the audit log.
        <a href="<?= h($localLink) ?>">Open the local reset link</a>.
    </div>
<?php endif; ?>
<p class="muted"><a href="login.php">Back to login</a></p>
<?php page_footer(); ?>
