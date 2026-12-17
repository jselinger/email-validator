<?php
require __DIR__.'/bootstrap.php'; require_once __DIR__.'/sender.php'; require __DIR__.'/validator.php'; require_once __DIR__.'/report.php';
if (PHP_SAPI!=='cli' && (!$config['cron_token'] || !hash_equals($config['cron_token'],$_GET['token'] ?? ''))) { http_response_code(403); exit('Forbidden'); }
$db=db(); if (!$db->query("SELECT GET_LOCK('EMAILV_cron',0)")->fetchColumn()) exit('Already running');
$mailbox=null; $exit=0;
try {
    $db->exec("UPDATE EMAILV_tests SET status='expired' WHERE status='pending' AND expires_at<UTC_TIMESTAMP()");
    $c=$config['imap'];
    $mailbox=imap_open($c['server'].$c['mailbox'],$c['user'],$c['password']);
    if (!$mailbox) throw new RuntimeException('IMAP connection failed');
    $folders=imap_list($mailbox,$c['server'],'*');
    if ($folders===false) throw new RuntimeException('Cannot list folders');
    if (!in_array($c['server'].$c['processed'],$folders,true) && !imap_createmailbox($mailbox,$c['server'].$c['processed'])) throw new RuntimeException('Cannot create processed folder');
    $state=imap_status($mailbox,$c['server'].$c['mailbox'],SA_UIDVALIDITY);
    if (!$state) throw new RuntimeException('Cannot obtain UIDVALIDITY');
    $uids=imap_search($mailbox,'ALL',SE_UID) ?: [];
    $processed=0;
    foreach ($uids as $uid) {
        if ($processed >= $config['max_emails_per_run']) break;
        $key=hash('sha256',$c['server'].'|'.$c['user'].'|'.$c['mailbox'].'|'.$state->uidvalidity.'|'.$uid);
        $q=$db->prepare('SELECT id FROM EMAILV_messages WHERE mailbox_key=?'); $q->execute([$key]);
        if ($q->fetch()) { if (imap_mail_move($mailbox,(string)$uid,$c['processed'],CP_UID)) imap_expunge($mailbox); continue; }
        $raw=imap_fetchheader($mailbox,$uid,FT_UID);
        if ($raw===false || strlen($raw)>$config['max_header_bytes']) continue;
        $headers = parse_headers($raw);
        $subjects = $headers['subject'] ?? [];
        if (count($subjects) !== 1) continue;
        $subject = $subjects[0];
        if (!preg_match('/^EMAILV-(?:[A-F0-9]{32}|[A-F0-9]{8}-[A-F0-9]{8}-[A-F0-9]{8})$/D', $subject)) continue;
        $q = $db->prepare("SELECT id FROM EMAILV_tests WHERE subject=? AND status='pending' AND expires_at>=UTC_TIMESTAMP()");
        $q->execute([$subject]);
        $match = $q->fetch();
        if (!$match) continue;
        $id = $match['id'];
        $message = null;
        $overview = imap_fetch_overview($mailbox, (string)$uid, FT_UID);
        $limit = $config['max_message_bytes'] ?? 10485760;
        if (isset($overview[0]->size) && $overview[0]->size <= $limit) {
            $body = imap_body($mailbox, $uid, FT_UID | FT_PEEK);
            if ($body !== false && strlen($raw)+strlen($body) <= $limit) {
                $message = rtrim($raw, "\r\n")."\r\n\r\n".$body;
            }
        }
        $results = analyze($headers, $config, $message);
        $db->beginTransaction();
        $db->prepare('INSERT INTO EMAILV_messages(test_id,mailbox_key,headers,results) VALUES (?,?,?,?)')->execute([$id,$key,$raw,json_encode($results,JSON_INVALID_UTF8_SUBSTITUTE|JSON_THROW_ON_ERROR)]);
        $db->prepare("UPDATE EMAILV_tests SET status='complete', sender_email=? WHERE id=?")->execute([ev_sender_email($raw), $id]); $db->commit();
        if (!imap_mail_move($mailbox,(string)$uid,$c['processed'],CP_UID) || !imap_expunge($mailbox)) log_event('warning',"Saved UID $uid but move failed");
        log_event('info',"Processed test $id"); $processed++;
    }
} catch (Throwable $e) { if ($db->inTransaction()) $db->rollBack(); log_event('error',$e->getMessage()); $exit=1; }
finally {
    if ($mailbox) imap_close($mailbox);
    try {
        if (filter_var($config['notify_to'],FILTER_VALIDATE_EMAIL) && filter_var($config['notify_from'],FILTER_VALIDATE_EMAIL)) {
            foreach ($db->query('SELECT m.*,t.subject FROM EMAILV_messages m JOIN EMAILV_tests t ON t.id=m.test_id WHERE m.notified_at IS NULL AND m.notify_attempts<10 ORDER BY m.id LIMIT 50') as $r) {
                $body="Email Validator results\nTest subject: ".($r['subject'] ?? 'legacy test')."\n\n";
                $body.=ev_report_text(json_decode($r['results'],true) ?: []);
                $body.="\n".rtrim($config['base_url'],'/').'/results.php?id='.$r['test_id'];
                $db->prepare('UPDATE EMAILV_messages SET notify_attempts=notify_attempts+1 WHERE id=?')->execute([$r['id']]);
                if (!empty($config['notify_html'])) { $body='<html><body><pre style="white-space:pre-wrap">'.htmlspecialchars($body,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8').'</pre></body></html>'; }
                $mailHeaders='From: '.$config['notify_from'].(!empty($config['notify_html'])?"\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8":'');
                if (mail($config['notify_to'],'Email Validator report',$body,$mailHeaders)) $db->prepare('UPDATE EMAILV_messages SET notified_at=UTC_TIMESTAMP() WHERE id=?')->execute([$r['id']]);
                else log_event('warning','Notification submission failed for '.$r['test_id']);
            }
        }
        $cutoff=gmdate('Y-m-d H:i:s',time()-86400*max(1,(int)$config['retention_days']));
        $db->prepare('DELETE FROM EMAILV_tests WHERE created_at<?')->execute([$cutoff]);
        $db->prepare('DELETE FROM EMAILV_logs WHERE created_at<?')->execute([$cutoff]);
    } catch(Throwable $e) { log_event('error',$e->getMessage()); $exit=1; }
    finally { $db->query("SELECT RELEASE_LOCK('EMAILV_cron')"); }
}
echo $exit?'Processing error; see logs.':'Finished'; exit($exit);
