<?php
require __DIR__.'/bootstrap.php';
web_auth();
page('Test history');
echo '<p><a href="sender-backfill.php">Sender backfill</a></p>';

$rows = db()->query('SELECT id, subject, sender_email, created_at, status
                     FROM EMAILV_tests ORDER BY created_at DESC LIMIT 200');
echo '<table><tr><th>Subject</th><th>Sender Domain</th><th>Created UTC</th><th>Status</th></tr>';
foreach ($rows as $row) {
    $email = $row['sender_email'] ?? '';
    $domain = $email !== '' ? strtolower(substr(strrchr($email, '@') ?: '@', 1)) : '';
    echo '<tr><td><a href="results.php?id='.h($row['id']).'">'.h($row['subject'] ?? '(legacy test)').'</a></td>';
    echo '<td>'.h($domain ?: '—').'</td><td>'.h($row['created_at']).'</td><td>'.h($row['status']).'</td></tr>';
}
echo '</table>';
finish();
