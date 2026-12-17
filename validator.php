<?php
require_once __DIR__.'/independent.php';
require_once __DIR__.'/gateway.php';
require_once __DIR__.'/enterprise.php';
function parse_headers(string $raw): array {
    $raw = preg_replace('/\r?\n[ \t]+/', ' ', $raw);
    $out = [];
    foreach (preg_split('/\r?\n/', $raw) as $line) {
        if (preg_match('/^([!-9;-~]+):\s*(.*)$/D', $line, $m)) $out[strtolower($m[1])][] = trim($m[2]);
    }
    return $out;
}
function addresses(string $value): array {
    preg_match_all('/[a-z0-9.!#$%&\'*+\/=?^_`{|}~-]+@[a-z0-9.-]+/i', $value, $m);
    return array_map('strtolower', $m[0]);
}
function dns_records(string $name, int $type): ?array {
    if (strlen($name)>253 || !preg_match('/^[a-z0-9_.-]+$/iD',$name)) return null;
    $r = @dns_get_record($name, $type);
    return $r === false ? null : $r;
}
function analyze(array $headers, array $config, ?string $rawMessage = null): array {
    $checks = [];
    $add = function($name,$status,$source,$detail) use (&$checks) { $checks[] = compact('name','status','source','detail'); };
    $auth = null;
    // Only the first Authentication-Results is considered. The receiving MTA must strip spoofed local authserv headers.
    $first = $headers['authentication-results'][0] ?? '';
    $authserv = strtolower(trim(explode(';',$first,2)[0]));
    if (in_array($authserv,array_map('strtolower',$config['trusted_authserv']),true)) $auth = $first;
    foreach (['spf','dkim','dmarc','arc'] as $method) {
        $values = [];
        if ($auth !== null) { preg_match_all('/(?:^|;)\s*'. $method .'\s*=\s*([a-z]+)/i',$auth,$m); $values=$m[1]; }
        $status = !$values ? 'UNKNOWN' : (count(array_unique($values))>1 ? 'REVIEW' : strtoupper($values[0]));
        $add(strtoupper($method),$status,'Receiver reported', $values ? $auth : 'No trusted result available');
    }
    $from = addresses($headers['from'][0] ?? '');
    $domain = count($headers['from'] ?? [])===1 && count($from)===1 ? substr(strrchr($from[0],'@'),1) : '';
    foreach (['DMARC DNS'=>'_dmarc.','MTA-STS DNS'=>'_mta-sts.','TLS-RPT DNS'=>'_smtp._tls.','BIMI DNS'=>'default._bimi.','From-domain TXT'=>'','From-domain MX'=>''] as $label=>$prefix) {
        $name=$prefix.$domain;
        $records=$domain?dns_records($name,$label==='From-domain MX'?DNS_MX:DNS_TXT):null;
        if ($label==='From-domain TXT' && is_array($records)) {
            $spfRecords=array_values(array_filter($records,fn($r)=>preg_match('/^v=spf1(?:\s|$)/i',$r['txt']??'')));
            $add('SPF DNS',$spfRecords?'INFO':'NOT FOUND','DNS',[$name,$spfRecords]);
        }
        $add($label,$records===null?'UNKNOWN':($records?'INFO':'NOT FOUND'),'DNS',[$domain?$name:'From domain unavailable',$records]);
    }
    if (empty($headers['dkim-signature'])) $add('DKIM selector','NONE','Header','No DKIM signature');
    foreach ($headers['dkim-signature'] ?? [] as $signature) {
        preg_match('/(?:^|;)\s*d\s*=\s*([^;\s]+)/i',$signature,$d);
        preg_match('/(?:^|;)\s*s\s*=\s*([^;\s]+)/i',$signature,$s);
        if (!isset($d[1],$s[1])) { $add('DKIM selector','WARN','Header','Missing d or s tag'); continue; }
        $name=$s[1].'._domainkey.'.$d[1]; $records=dns_records($name,DNS_TXT);
        $add('DKIM selector','INFO','DNS',[$name,$records]);
        foreach ($records ?? [] as $record) {
            $txt=$record['txt'] ?? '';
            if (preg_match('/(?:^|;)\s*p\s*=\s*([^;]*)/i',$txt,$p)) {
                $key=preg_replace('/\s+/','',$p[1]);
                if ($key==='') { $add('DKIM key','WARN','DNS','Revoked key'); continue; }
                if (preg_match('/(?:^|;)\s*k\s*=\s*ed25519/i',$txt)) { $add('DKIM key','INFO','DNS','Ed25519 key bytes: '.strlen(base64_decode($key,true) ?: '')); continue; }
                $pub=@openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n".chunk_split($key,64,"\n")."-----END PUBLIC KEY-----");
                $bits=$pub ? openssl_pkey_get_details($pub)['bits'] : null;
                $add('DKIM key',$bits===null?'UNKNOWN':($bits<1024?'WARN':'INFO'),'DNS',$bits===null?'Unable to parse RSA key':"RSA $bits bits; see Independent DKIM result");
            }
        }
    }
    $gateway=ev_gateway($headers,$config);
    $ip=$gateway['ip'];
    foreach ($gateway['hops'] as $i=>$hop) $add('Delivery hop','INFO','Receiver header',ev_hop_details($hop,$headers['received'][$i]??''));
    // Earlier hops are untrusted display evidence only; never use for SPF.
    foreach (array_slice($headers['received']??[],count($gateway['hops']),20) as $line) {
        $hop=['header'=>$line];
        if (preg_match('/^from\s+([^\s]+)/i',$line,$m)) $hop['from']=$m[1];
        if (preg_match('/\bby\s+([^\s]+)/i',$line,$m)) $hop['by']=$m[1];
        if (preg_match('/\bTLSv?(1\.[0-3])\b/i',$line,$m)) $hop['tls']=$m[1];
        if (preg_match('/\bwith\s+(ESMTPSA|ESMTPA|ESMTPS|ESMTP|SMTP)\b/i',$line,$m)) $hop['protocol']=$m[1];
        $add('Delivery hop','INFO','Earlier header (unverified)',ev_hop_details($hop,$line));
    }
    foreach (['x-mailer'=>'Email client','content-language'=>'Message language'] as $key=>$label) {
        if (isset($headers[$key][0])) $add($label,'INFO','Header (unverified)',$headers[$key][0]);
    }
    $spam=ev_spam($headers,$config);
    if ($spam!==null) $add('SpamAssassin',$spam['spam']?'WARN':'PASS','Receiver reported',$spam);
    if (preg_match('/^<SRS[01][=+-]/i',$headers['return-path'][0] ?? '')) $add('SRS forwarding','INFO','Header','Return-Path rewritten; original envelope requires trusted ingress evidence');
    if ($ip) {
        $ptr=@gethostbyaddr($ip); $add('Sending IP','INFO','Receiver header',$ip);
        $add('Reverse DNS',$ptr && $ptr!==$ip?'PASS':'UNKNOWN','DNS',$ptr ?: 'Lookup failed');
        if ($ptr && $ptr!==$ip) {
            $records=dns_records($ptr,DNS_A|DNS_AAAA); $match=false;
            foreach ($records ?? [] as $r) { $candidate=$r['ip'] ?? $r['ipv6'] ?? ''; if ($candidate && inet_pton($candidate)===inet_pton($ip)) $match=true; }
            $add('Forward-confirmed rDNS',$records===null?'UNKNOWN':($match?'PASS':'WARN'),'DNS',[$ptr,$records]);
        }
    } else $add('Sending IP / reverse DNS','UNKNOWN','Receiver header','No supported trusted ingress header');
    foreach ($headers as $name=>$values) if (preg_match('/^(x-spam|x-forefront|x-microsoft-antispam|x-ms-exchange-organization-(scl|bcl)|arc-|received-spf|list-unsubscribe|reply-to|return-path|message-id|mime-version|content-type|date|from|to)/',$name)) $add($name,'INFO','Header (not independently verified)',$values);
    return array_merge($checks, ev_enterprise($headers), independent_checks($headers,$config,$rawMessage,$ip,$gateway));
}
