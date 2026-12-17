<?php
require __DIR__.'/bootstrap.php';
web_auth();
$domain = strtolower(trim((string)($_GET['domain'] ?? '')));
$status = (string)($_GET['status'] ?? '');
$auth = (string)($_GET['auth'] ?? '');
$where=[]; $params=[];
if ($domain !== '') { $where[]="LOWER(SUBSTRING_INDEX(t.sender_email,'@',-1)) = ?"; $params[]=$domain; }
if (in_array($status,['pending','complete','expired'],true)) { $where[]='t.status=?'; $params[]=$status; }
$q=db()->prepare('SELECT t.id,t.subject,t.sender_email,t.created_at,t.status,m.results FROM EMAILV_tests t LEFT JOIN EMAILV_messages m ON m.test_id=t.id'.($where?' WHERE '.implode(' AND ',$where):'').' ORDER BY t.created_at DESC');
$q->execute($params);
$rows=[];
foreach ($q as $row) {
    $checks=json_decode($row['results']??'[]',true)?:[];
    $states=[];
    foreach ($checks as $c) if(in_array($c['name'],['Independent SPF','Independent DKIM','Independent DMARC'],true)) $states[$c['name']][]=$c['status'];
    $all=true; foreach(['Independent SPF','Independent DKIM','Independent DMARC'] as $name) if(!in_array('PASS',$states[$name]??[],true)) $all=false;
    $row['auth']=$all?'PASS':($states?'OTHER':'UNKNOWN');
    if(in_array($auth,['PASS','OTHER','UNKNOWN'],true)&&$row['auth']!==$auth) continue;
    $row['domain']=strtolower(substr(strrchr($row['sender_email']??'','@')?:'@',1));
    $rows[]=$row;
    if(count($rows)>=2000) break;
}
if(isset($_GET['csv'])) {
    header('Content-Type: text/csv; charset=UTF-8'); header('Content-Disposition: attachment; filename="email-validator-history.csv"');
    $out=fopen('php://output','w'); fputcsv($out,['Subject','Sender domain','Created UTC','Status','Independent authentication']);
    foreach($rows as $r) fputcsv($out,array_map(fn($v)=>preg_match('/^[=+\-@\t\r\n]/',(string)$v)?"'".$v:$v,[$r['subject'],$r['domain'],$r['created_at'],$r['status'],$r['auth']]));
    exit;
}
page('Test history');
echo '<p><a href="sender-backfill.php">Sender backfill</a></p><form method="get"><label>Sender domain <input name="domain" value="'.h($domain).'"></label> <label>Status <select name="status">';
foreach([''=>'All','pending'=>'Pending','complete'=>'Complete','expired'=>'Expired'] as $v=>$label) echo '<option value="'.h($v).'"'.($status===$v?' selected':'').'>'.h($label).'</option>';
echo '</select></label> <label>Authentication <select name="auth">';
foreach([''=>'All','PASS'=>'All three pass','OTHER'=>'Not all pass','UNKNOWN'=>'No results'] as $v=>$label) echo '<option value="'.h($v).'"'.($auth===$v?' selected':'').'>'.h($label).'</option>';
echo '</select></label> <button>Filter</button> <button name="csv" value="1">Export CSV</button></form><p>Showing up to 200 matches; CSV up to 2,000.</p><table><tr><th>Subject</th><th>Sender domain</th><th>Created UTC</th><th>Status</th><th>Authentication</th></tr>';
foreach(array_slice($rows,0,200) as $r) echo '<tr><td><a href="results.php?id='.h($r['id']).'">'.h($r['subject']).'</a></td><td>'.h($r['domain']?:'—').'</td><td>'.h($r['created_at']).'</td><td>'.h($r['status']).'</td><td>'.h($r['auth']).'</td></tr>';
echo '</table>'; finish();
