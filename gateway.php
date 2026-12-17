<?php
// Trust only explicitly configured gateways. The provider must sanitize forged local headers.
function ev_gateway(array $headers, array $config): array {
    $trusted = array_map('strtolower', $config['trusted_received_by'] ?? []);
    $relays = array_map('strtolower', $config['trusted_internal_relays'] ?? []);
    $out = ['ip'=>null, 'helo'=>null, 'sender'=>null, 'by'=>null, 'hops'=>[]];
    foreach ($headers['received'] ?? [] as $line) {
        if (!preg_match('/\bby\s+([a-z0-9.-]+)/i', $line, $by) || !in_array(strtolower($by[1]), $trusted, true)) break;
        if (!preg_match('/^from\s+([a-z0-9.-]+)\s+.*?\[(?:IPv6:)?([a-f0-9:.]+)\]/i', $line, $from) || !filter_var($from[2], FILTER_VALIDATE_IP)) break;
        $hop = ['from'=>$from[1], 'ip'=>$from[2], 'by'=>$by[1]];
        if (preg_match('/\bTLSv?(1\.[0-3])\b/i', $line, $m)) $hop['tls']=$m[1];
        if (preg_match('/\bcipher\s+([a-z0-9_-]+)/i', $line, $m)) $hop['cipher']=$m[1];
        $out['hops'][]=$hop;
        if (in_array(strtolower($from[1]), $relays, true)) continue;
        $out['ip']=$from[2]; $out['helo']=$from[1]; $out['by']=strtolower($by[1]); break;
    }
    if ($out['ip'] && !empty($config['trust_received_spf'])) {
        // Require a unique matching receiver and client IP; never decode SRS as proof.
        $matches=[];
        foreach ($headers['received-spf'] ?? [] as $line) {
            if (!preg_match('/\breceiver=([a-z0-9.-]+)/i',$line,$r) || strtolower($r[1])!==$out['by']) continue;
            if (!preg_match('/\bclient-ip="?([a-f0-9:.]+)"?/i',$line,$p) || @inet_pton($p[1])!==inet_pton($out['ip'])) continue;
            if (!preg_match('/\benvelope-from="([^"\r\n]*)"/i',$line,$s)) continue;
            if ($s[1]!=='' && !filter_var($s[1],FILTER_VALIDATE_EMAIL)) continue;
            $matches[]=$s[1];
        }
        if (count($matches)===1) $out['sender']=$matches[0];
    }
    return $out;
}
function ev_spam(array $headers, array $config): ?array {
    $trusted=array_map('strtolower',$config['trusted_spam_hosts'] ?? []);
    $hosts=$headers['x-spam-check-by'] ?? [];
    $values=$headers['x-spam-status'] ?? [];
    if (count($hosts)!==1 || !in_array(strtolower($hosts[0]),$trusted,true) || count($values)!==1) return null;
    if (!preg_match('/^(Yes|No),\s*(?:hits|score)=(-?\d+(?:\.\d+)?)\s+required=(-?\d+(?:\.\d+)?)/i',$values[0],$m)) return null;
    $out=['spam'=>strtolower($m[1])==='yes','score'=>(float)$m[2],'threshold'=>(float)$m[3]];
    if (preg_match('/\btests=([^\s]+)/',$values[0],$t)) $out['rules']=explode(',',$t[1]);
    if (preg_match('/\bversion=([^\s]+)/',$values[0],$v)) $out['version']=$v[1];
    return $out;
}
