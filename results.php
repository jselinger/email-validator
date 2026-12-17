<?php
require __DIR__.'/bootstrap.php'; web_auth(); require_once __DIR__.'/report.php';
$q=db()->prepare('SELECT t.*,m.headers,m.results,m.notified_at FROM EMAILV_tests t LEFT JOIN EMAILV_messages m ON m.test_id=t.id WHERE t.id=?'); $q->execute([$_GET['id'] ?? '']); $r=$q->fetch();
if (!$r) { http_response_code(404); exit('Test not found'); }
$status=$r['status']==='pending' && strtotime($r['expires_at'])<time()?'expired':$r['status'];
if ($status==='pending') header('Refresh: 5');
page('Test results'); echo '<p>To: <strong>'.h($r['address']).'</strong></p><p>Subject: <strong>'.h($r['subject'] ?? '(legacy address-based test)').'</strong></p><p>Status: '.h($status).'</p>';
function ev_tree(array $nodes): string {
    $html='<ul class="nested">';
    foreach ($nodes as $node) {
        $term=$node['term']??''; $label=h($term); if (preg_match('/^[+?~-]?(include:|redirect=|exists:|a(?:[:\/]|$)|mx(?:[:\/]|$)|ptr(?:[:]|$))/i',$term)) $label.=' <small>(1 DNS term)</small>';
        $html.='<li>'.(!empty($node['children'])?'<details><summary>'.$label.'</summary>'.ev_tree($node['children']).'</details>':$label).'</li>';
    }
    return $html.'</ul>';
}
function ev_nested($value): string {
    if (!is_array($value)) return h(is_bool($value)?($value?'Yes':'No'):($value??'UNKNOWN'));
    $html='<ul class="nested">';
    foreach ($value as $key=>$item) $html.='<li>'.(is_string($key)?'<strong>'.h($key).': </strong>':'').ev_nested($item).'</li>';
    return $html.'</ul>';
}
function render_detail($detail): string {
    if (!is_array($detail)) return '<pre>'.h($detail).'</pre>';
    $records=$detail;
    $label='';
    if (isset($detail[0],$detail[1]) && is_string($detail[0]) && is_array($detail[1])) { $label='<p>'.h($detail[0]).'</p>'; $records=$detail[1]; }
    $html=$label;
    if (isset($records[0]) && is_array($records[0]) && isset($records[0]['type'])) {
        if ($records[0]['type']==='MX') usort($records,fn($a,$b)=>($a['pri']??0)<=>($b['pri']??0));
        $html.='<table><tr><th>Type</th><th>Value</th><th>Priority</th><th>TTL</th></tr>';
        foreach ($records as $r) $html.='<tr><td>'.h($r['type']).'</td><td>'.(strlen($r['txt']??'')>180?'<details><summary>Show TXT record</summary><pre>'.h($r['txt']).'</pre></details>':h($r['txt'] ?? $r['target'] ?? $r['ip'] ?? $r['ipv6'] ?? '')).'</td><td>'.h($r['pri'] ?? '').'</td><td>'.h($r['ttl'] ?? '').'</td></tr>';
        $html.='</table>';
    } elseif (!array_is_list($records)) {
        $html.='<dl>'; foreach ($records as $k=>$v) $html.='<dt>'.h($k).'</dt><dd>'.($k==='tree' && is_array($v)?ev_tree($v):ev_nested($v===''?'None':$v)).'</dd>'; $html.='</dl>';
    }
    return $html.'<details><summary>Raw details</summary><pre>'.h(json_encode($detail,JSON_PRETTY_PRINT|JSON_INVALID_UTF8_SUBSTITUTE)).'</pre></details>';
}
if ($r['results']) {
    $checks=ev_report_enrich(json_decode($r['results'],true) ?: []);
    $groups=[]; foreach ($checks as $c) $groups[ev_report_group($c['name'])][]=$c;
    echo '<div class="summary">';
    foreach (['SPF','DKIM','DMARC','ARC'] as $method) {
        $rows=array_values(array_filter($checks,fn($c)=>$c['name']===$method || $c['name']==='Independent '.$method));
        echo '<section><h2>'.h($method).'</h2>';
        foreach ($rows as $c) echo '<p><strong class="'.h(strtolower($c['status'])).'">'.h($c['status']).'</strong><br><small>'.h($c['name']===$method?'Receiver reported':'Independent').'</small></p>';
        echo '</section>';
    }
    echo '</div>';
    $recs=ev_recommendations($checks);
    if ($recs) { echo '<h2>Recommendations</h2><ul>'; foreach ($recs as $rec) echo '<li>'.h($rec).'</li>'; echo '</ul>'; }
    foreach (['Authentication','Sending server and delivery','Spam and reputation','Domain security','Additional headers'] as $group) {
        if (empty($groups[$group])) continue;
        echo '<details class="report-group"><summary>'.h($group).'</summary>'; 
        $rows=$groups[$group];
        if ($group==='Sending server and delivery') { $hops=array_values(array_filter($rows,fn($c)=>$c['name']==='Delivery hop')); $rows=array_merge(array_reverse($hops),array_values(array_filter($rows,fn($c)=>$c['name']!=='Delivery hop'))); }
        if ($group==='Sending server and delivery' && !empty($hops)) { echo '<ol class="deliverypath">'; $previous=null; $first=null; $last=null; foreach (array_reverse($hops) as $hop) {
            $d=$hop['detail']; $t=isset($d['timestamp_utc'])?strtotime($d['timestamp_utc']):false;
            $delta=$t!==false && $previous!==null?$t-$previous:null;
            echo '<li>'.h($d['from']??'?').' → '.h($d['by']??'?').' <small>'.h($hop['source']).' | '.h($d['timestamp_utc']??'Time unavailable').' | '.h(isset($d['tls'])?'TLS '.$d['tls']:'TLS unknown').($delta!==null?' | '.h($delta.' sec'.($delta<0?' (clock discrepancy)':'')):'').'</small><details><summary>Hop details</summary>'.render_detail($d).'</details></li>';
            if ($t!==false) { $first??=$t; $last=$t; } $previous=$t===false?null:$t;
        } if ($first!==null && $last!==null) echo '<li>Reported elapsed time: '.h($last-$first).' seconds (header timestamps)</li>'; echo '</ol>'; }
        $seenAuth=[]; $microsoftOpen=false;
        foreach ($rows as $c) {
            if ($c['name']==='Delivery hop') continue;
            if ($c['name']==='Microsoft 365 antispam' && !$microsoftOpen) { echo '<details><summary>Microsoft 365 filtering stages</summary>'; $microsoftOpen=true; }
            if ($c['name']!=='Microsoft 365 antispam' && $microsoftOpen) { echo '</details>'; $microsoftOpen=false; }
            echo '<section class="check"><div class="checkhead"><strong>'.h($c['name']).'</strong> — <strong class="'.h(strtolower($c['status'])).'">'.h($c['status']).'</strong></div><small>'.h($c['source']).'</small>';
            if ($group==='Additional headers' || $c['name']==='Delivery hop' || str_starts_with($c['name'],'x-')) echo '<details><summary>Details</summary>'.render_detail($c['detail']).'</details>';
            elseif (in_array($c['name'],['SPF','DKIM','DMARC','ARC']) && is_string($c['detail'])) { if (!isset($seenAuth[$c['detail']])) echo render_detail($c['detail']); else echo '<p>See shared receiver authentication header above.</p>'; $seenAuth[$c['detail']]=true; }
            else echo render_detail($c['detail']);
            echo '</section>';
        }
        if ($microsoftOpen) echo '</details>';
        echo '</details>'; 
    }
    echo '<details><summary>Raw headers</summary><pre>'.h($r['headers']).'</pre></details>';
} elseif ($status==='pending') echo '<p>Send your email now using the exact subject shown above. This page refreshes every five seconds.</p>';
finish();
