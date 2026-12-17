<?php
// Extract a single reported From mailbox, not the rewritten envelope sender.
function ev_sender_email(string $raw): ?string
{
    $raw = preg_replace('/\r?\n[ \t]+/', ' ', $raw);
    preg_match_all('/^From:[ \t]*(.*)$/mi', $raw, $matches);
    if (count($matches[1]) !== 1) {
        return null;
    }
    $value = trim($matches[1][0]);
    // IMAP's RFC822 parser handles quoted display names and comments.
    $parsed = @imap_rfc822_parse_adrlist($value, '.INVALID');
    if (!is_array($parsed) || count($parsed) !== 1) {
        return null;
    }
    $address = $parsed[0];
    $email = ($address->mailbox ?? '').'@'.($address->host ?? '');
    if (strlen($email) > 254 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return null;
    }
    return $email;
}
