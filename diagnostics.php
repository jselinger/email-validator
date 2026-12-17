<?php
require __DIR__.'/bootstrap.php'; web_auth(); page('System diagnostics');
$rows=['Application'=>'0.3.8','PHP'=>PHP_VERSION,'HTTPS streams'=>ini_get('allow_url_fopen')?'Enabled':'Disabled','IP lookup provider'=>$config['ip_info_provider']??'ipinfo','IP lookup enabled'=>empty($config['ip_info_enabled'])?'No':'Yes'];
foreach (['pdo_mysql','imap','openssl','curl','sodium'] as $ext) $rows[$ext]=extension_loaded($ext)?'Available':'Missing';
try { $rows['IP cache rows']=db()->query('SELECT COUNT(*) FROM EMAILV_ip_cache')->fetchColumn(); $rows['Database']='Connected'; } catch(Throwable $e) { $rows['Database/cache']='Unavailable'; }
echo '<table>'; foreach ($rows as $k=>$v) echo '<tr><th>'.h($k).'</th><td>'.h($v).'</td></tr>'; echo '</table><p>Passive checks only; no IMAP login or external HTTPS request performed.</p>'; finish();
