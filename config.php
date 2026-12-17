<?php
return [
    'base_url' => 'https://example.com/email-validator',
    'test_email' => 'validator@example.com',
    'db' => ['dsn'=>'mysql:host=localhost;dbname=emailvalidator;charset=utf8mb4','user'=>'','password'=>''],
    'imap' => ['server'=>'{mail.example.com:993/imap/ssl}','mailbox'=>'INBOX','user'=>'','password'=>'','processed'=>'Processed'],
    'trusted_authserv' => ['mail.example.com'],
    'trusted_received_by' => ['mail.example.com'],
    'trusted_internal_relays' => [],
    'trust_received_spf' => false,
    'trusted_spam_hosts' => [],
    'admin_user' => 'admin',
    'admin_password_hash' => '', // Generate with password_hash(); empty disables web access.
    'cron_token' => '',
    'notify_to' => 'admin@example.com',
    'notify_from' => 'validator@example.com',
    'expire_minutes' => 60,
    'retention_days' => 90,
    'max_emails_per_run' => 50,
    'trust_original_envelope' => false,
    'max_message_bytes' => 10485760,
    'dnsbl_zones' => [], // Enable only authorized provider zones
    'ip_info_enabled' => false,
    'ip_info_token' => '',
    'ip_info_provider' => 'ipinfo', // ipinfo or rdap
    'ip_cache_days' => 7,
    'dnsbl_ipv6_zones' => [], // Only zones explicitly supporting IPv6.
    'notify_html' => false,
    'max_header_bytes'  => 262144,
];
