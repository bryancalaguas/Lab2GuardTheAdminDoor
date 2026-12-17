<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

if (current_admin() !== null) {
    redirect('admin.php');
}

$errors = [];
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $email = normalise_email((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');

    if (!hash_equals($password, $confirm)) {
        $errors[] = 'The passwords do not match.';
    }

    if ($errors === []) {
        try {
            create_admin($pdo, $email, $password);
            flash('success', 'Account created. You can now log in.');
            redirect('login.php');
        } catch (InvalidArgumentException | DomainException $exception) {
            $errors[] = $exception->getMessage();
        }
    }
}

page_header('Sign up');
?>
<h1>Create an admin account</h1>
<p class="muted">Teaching fixture: use a synthetic address ending in <code>@<?= h(ALLOWED_DOMAIN) ?></code>.</p>

<?php if ($errors !== []): ?>
    <div class="flash error"><ul><?php foreach ($errors as $error): ?><li><?= h($error) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>

<form method="post" action="signup.php" class="card">
    <?= csrf_field() ?>
    <label>Admin email
        <input type="email" name="email" value="<?= h($email) ?>" required autocomplete="username">
    </label>
    <label>Password
        <input type="password" name="password" required minlength="12" autocomplete="new-password">
        <span class="hint">At least 12 characters, including a letter and a digit.</span>
    </label>
    <label>Confirm password
        <input type="password" name="confirm_password" required minlength="12" autocomplete="new-password">
    </label>
    <button type="submit">Create account</button>
</form>
<p class="muted">Already registered? <a href="login.php">Log in</a>.</p>
<?php page_footer(); ?>
