<?php
require __DIR__.'/bootstrap.php'; web_auth(); page('Processing logs'); echo '<table><tr><th>UTC</th><th>Level</th><th>Message</th></tr>';
foreach (db()->query('SELECT * FROM EMAILV_logs ORDER BY id DESC LIMIT 200') as $r) echo '<tr><td>'.h($r['created_at']).'</td><td>'.h($r['level']).'</td><td>'.h($r['message']).'</td></tr>';
echo '</table>'; finish();
