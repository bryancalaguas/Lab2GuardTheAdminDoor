<?php
declare(strict_types=1);

function page_header(string $title): void
{
    ?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= h($title) ?> &middot; University Admin</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
<header class="bar">
    <a class="brand" href="index.php">University Admin</a>
    <nav>
        <?php if (current_admin() !== null): ?>
            <a href="admin.php">Dashboard</a>
            <form class="inline" method="post" action="logout.php">
                <?= csrf_field() ?>
                <button type="submit" class="link">Log out</button>
            </form>
        <?php else: ?>
            <a href="login.php">Log in</a>
            <a href="signup.php">Sign up</a>
        <?php endif; ?>
    </nav>
</header>
<main>
<?php foreach (['success', 'error', 'notice'] as $kind): ?>
    <?php if (($message = flash_get($kind)) !== null): ?>
        <p class="flash <?= h($kind) ?>"><?= h($message) ?></p>
    <?php endif; ?>
<?php endforeach; ?>
<?php
}

function page_footer(): void
{
    ?>
</main>
<footer class="foot">SIA01 teaching fixture &middot; synthetic data only</footer>
</body>
</html>
<?php
}
