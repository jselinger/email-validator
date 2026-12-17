<?php
require __DIR__.'/bootstrap.php'; web_auth(); page('IP cache');
try { $rows=db()->query('SELECT ip_address,hostname,organization,country,last_seen,last_lookup FROM EMAILV_ip_cache ORDER BY last_seen DESC LIMIT 500')->fetchAll(); echo '<table><tr><th>IP</th><th>Hostname</th><th>Organization</th><th>Country</th><th>Last seen</th><th>Last lookup</th></tr>'; foreach ($rows as $row) { echo '<tr>'; foreach ($row as $v) echo '<td>'.h($v).'</td>'; echo '</tr>'; } echo '</table>'; } catch(Throwable $e) { echo '<p>Cache unavailable. Check database migration.</p>'; } finish();
