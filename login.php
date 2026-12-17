<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

if (current_admin() !== null) {
    redirect('admin.php');
}

$error = null;
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $email = normalise_email((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    $admin = verify_credentials($pdo, $email, $password);
    if ($admin !== null) {
        session_regenerate_id(true);
        $_SESSION['admin'] = $admin;
        redirect('admin.php');
    }

    $error = 'Invalid email or password.';
}

page_header('Log in');
?>
<h1>Admin login</h1>
<?php if ($error !== null): ?>
    <p class="flash error"><?= h($error) ?></p>
<?php endif; ?>

<form method="post" action="login.php" class="card">
    <?= csrf_field() ?>
    <label>Admin email
        <input type="email" name="email" value="<?= h($email) ?>" required autocomplete="username">
    </label>
    <label>Password
        <input type="password" name="password" required autocomplete="current-password">
    </label>
    <button type="submit">Log in</button>
</form>
<p class="muted"><a href="forgot.php">Forgot your password?</a> &middot; <a href="signup.php">Create an account</a></p>
<?php page_footer(); ?>
