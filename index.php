<?php
require __DIR__.'/bootstrap.php'; web_auth(); session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
if ($_SERVER['REQUEST_METHOD']==='POST') {
    if (!hash_equals($_SESSION['csrf'],$_POST['csrf'] ?? '')) { http_response_code(403); exit; }
    $id = bin2hex(random_bytes(16));
    $address = $config['test_email'];
    if (!filter_var($address, FILTER_VALIDATE_EMAIL)) { http_response_code(500); exit('Invalid test_email configuration'); }
    $subject = 'EMAILV-'.implode('-',str_split(strtoupper(bin2hex(random_bytes(12))),8));
    db()->prepare('INSERT INTO EMAILV_tests(id,address,subject,expires_at) VALUES (?,?,?,?)')->execute([$id,$address,$subject,gmdate('Y-m-d H:i:s',time()+60*$config['expire_minutes'])]);
    header('Location: results.php?id='.$id); exit;
}
page('New email test'); echo '<p>Generate a unique subject and send a test email to the configured mailbox.</p><form method="post"><input type="hidden" name="csrf" value="'.h($_SESSION['csrf']).'"><button>Generate test subject</button></form>'; finish();
