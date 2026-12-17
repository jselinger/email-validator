<?php
$config = require __DIR__.'/config.php';
date_default_timezone_set('UTC');
function h($s): string { return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function db(): PDO {
    global $config;
    static $db;
    return $db ??= new PDO($config['db']['dsn'], $config['db']['user'], $config['db']['password'], [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
}
function web_auth(): void {
    global $config;
    if (!$config['admin_password_hash'] || !hash_equals($config['admin_user'], $_SERVER['PHP_AUTH_USER'] ?? '') || !password_verify($_SERVER['PHP_AUTH_PW'] ?? '', $config['admin_password_hash'])) {
        header('WWW-Authenticate: Basic realm="Email Validator"'); http_response_code(401); exit('Authentication required');
    }
    header('Cache-Control: no-store');
    header('Referrer-Policy: no-referrer');
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'none'; frame-ancestors 'none'; form-action 'self'");
}
function log_event($level,$message): void { db()->prepare('INSERT INTO EMAILV_logs(level,message) VALUES (?,?)')->execute([$level,$message]); }
function page($title): void {
    global $config;
    $cronLink = '';
    if (!empty($config['cron_token'])) {
        $url = rtrim($config['base_url'], '/').'/cron.php?token='.rawurlencode($config['cron_token']);
        $cronLink = ' | <a href="'.h($url).'" target="_blank" rel="noopener noreferrer">Run Cron Now</a>';
    }
    echo '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>'.h($title).'</title><link rel="stylesheet" href="style.css"></head><body><main><nav><a href="index.php">Email Validator</a> | <a href="history.php">History</a> | <a href="logs.php">Logs</a> | <a href="diagnostics.php">Diagnostics</a> | <a href="ip-cache.php">IP cache</a>'.$cronLink.'</nav><h1>'.h($title).'</h1>'; }
function finish(): void { echo '</main></body></html>'; }
