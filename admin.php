<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

$admin = require_admin();
$logs = $pdo->query('SELECT event, actor, ip, created_at, detail FROM audit_log ORDER BY id DESC LIMIT 20')->fetchAll();
?>
<?php page_header('Admin dashboard'); ?>
<h1>Admin dashboard</h1>
<p>Signed in as <strong><?= h($admin['email']) ?></strong>.</p>

<section class="card">
    <h2>Recent audit events</h2>
    <p class="muted">Times are UTC. The fixture never records passwords or raw reset tokens.</p>
    <table>
        <thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>IP</th><th>Detail</th></tr></thead>
        <tbody>
        <?php foreach ($logs as $log): ?>
            <tr>
                <td><?= h($log['created_at']) ?></td>
                <td><?= h($log['event']) ?></td>
                <td><?= h($log['actor'] ?? '') ?></td>
                <td><?= h($log['ip']) ?></td>
                <td><?= h($log['detail'] ?? '') ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</section>
<?php page_footer(); ?>
