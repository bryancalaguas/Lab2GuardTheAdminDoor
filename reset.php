<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

$token = (string) ($_POST['token'] ?? $_GET['token'] ?? '');
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');

    if (!hash_equals($password, $confirm)) {
        $errors[] = 'The passwords do not match.';
    }

    if ($errors === []) {
        try {
            reset_password_with_token($pdo, $token, $password);
            session_regenerate_id(true);
            unset($_SESSION['admin']);
            flash('success', 'Password updated. Log in with your new password.');
            redirect('login.php');
        } catch (InvalidArgumentException | DomainException $exception) {
            $errors[] = $exception->getMessage();
        }
    }
}

page_header('Reset password');
?>
<h1>Choose a new password</h1>
<?php if ($errors !== []): ?>
    <div class="flash error"><ul><?php foreach ($errors as $error): ?><li><?= h($error) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>

<?php if ($token !== ''): ?>
    <form method="post" action="reset.php" class="card">
        <?= csrf_field() ?>
        <input type="hidden" name="token" value="<?= h($token) ?>">
        <label>New password
            <input type="password" name="password" required minlength="12" autocomplete="new-password">
            <span class="hint">At least 12 characters, including a letter and a digit.</span>
        </label>
        <label>Confirm new password
            <input type="password" name="confirm_password" required minlength="12" autocomplete="new-password">
        </label>
        <button type="submit">Update password</button>
    </form>
<?php else: ?>
    <p class="flash error">Open the reset link from the forgot-password step.</p>
<?php endif; ?>
<p class="muted"><a href="login.php">Back to login</a></p>
<?php page_footer(); ?>
