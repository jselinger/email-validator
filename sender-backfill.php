<?php
require __DIR__.'/bootstrap.php';
require __DIR__.'/sender.php';
web_auth();
page('Sender backfill');

// Explicit POST, with a same-origin check to prevent cross-site requests.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    $url = parse_url($config['base_url']);
    $expected = ($url['scheme'] ?? 'https').'://'.($url['host'] ?? '').(isset($url['port']) ? ':'.$url['port'] : '');
    if ($origin !== $expected) {
        http_response_code(403);
        exit('Invalid request origin');
    }
    $db = db();
    $select = $db->prepare('SELECT t.id, m.headers FROM EMAILV_tests t JOIN EMAILV_messages m ON m.test_id=t.id WHERE t.sender_email IS NULL AND t.id > ? ORDER BY t.id LIMIT 100');
    $update = $db->prepare('UPDATE EMAILV_tests SET sender_email=? WHERE id=? AND sender_email IS NULL');
    $cursor = '';
    $saved = $skipped = 0;
    do {
        $select->execute([$cursor]);
        $rows = $select->fetchAll();
        foreach ($rows as $row) {
            $cursor = $row['id'];
            $email = ev_sender_email($row['headers']);
            if ($email === null) {
                $skipped++;
                continue;
            }
            $update->execute([$email, $cursor]);
            $saved += $update->rowCount();
        }
    } while (count($rows) === 100);
    echo '<p>Updated: '.h($saved).'; skipped (missing or ambiguous From): '.h($skipped).'.</p>';
}
echo '<p>Populate missing sender addresses from stored message headers. Existing sender addresses are preserved.</p>';
echo '<form method="post"><button type="submit">Backfill sender addresses</button></form><p><a href="history.php">Return to history</a></p>';
finish();
