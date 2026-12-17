<?php
// Upstream headers are informational, never trusted authentication inputs.
function ev_enterprise(array $headers): array {
    $out = [];
    $add = function ($name, $detail) use (&$out) {
        $out[] = ['name'=>$name, 'status'=>'INFO', 'source'=>'Upstream header (unverified)', 'detail'=>$detail];
    };
    foreach (['x-forefront-antispam-report','x-forefront-antispam-report-untrusted','x-microsoft-antispam','x-microsoft-antispam-untrusted'] as $key) {
        foreach ($headers[$key] ?? [] as $value) {
            $fields = ['header'=>$key];
            foreach (explode(';', $value) as $part) {
                $pair = explode(':', $part, 2);
                if (count($pair) === 2 && in_array($pair[0], ['SCL','BCL','SFV','DIR','CIP','CTRY','LANG','CAT','IPV','H','PTR'], true)) $fields[$pair[0]] = $pair[1];
                if (count($pair)===2 && $pair[0]==='CIP' && $pair[1]==='255.255.255.255') $fields['IP note']='Special-purpose broadcast address; not a reputation target';
            }
            $add('Microsoft 365 antispam', $fields);
        }
    }
    foreach (['x-ms-exchange-authentication-results','authentication-results-original','authentication-results','arc-authentication-results'] as $key) {
        foreach ($headers[$key] ?? [] as $value) $add('Authentication history', ['header'=>$key,'reported_result'=>$value]);
    }
    foreach (['x-mimecast-spam-score'=>'Mimecast spam score','x-mimecast-originator'=>'Mimecast originator','x-exclaimerhostedsignatures-messageprocessed'=>'Exclaimer processing','x-exclaimerproxylatency'=>'Exclaimer proxy latency (raw)','x-exclaimerimprintlatency'=>'Exclaimer imprint latency (raw)','x-exclaimerimprintaction'=>'Exclaimer imprint action','x-ms-exchange-senderadcheck'=>'Microsoft sender AD check'] as $key=>$name) {
        foreach ($headers[$key] ?? [] as $value) $add($name, $value);
    }
    $observed=[];
    foreach ($headers['received']??[] as $line) {
        foreach (['Microsoft 365'=>'/(?:outlook\.com|office365\.com)\b/i','Exclaimer'=>'/exclaimer\.net\b/i','Mimecast'=>'/mimecast\.com\b/i','Pair Networks'=>'/pair\.com\b/i','Google'=>'/google\.com\b/i'] as $provider=>$pattern) if (preg_match($pattern,$line)) $observed[$provider]='Observed in Received header';
    }
    if ($observed) $add('Infrastructure',$observed);
    return $out;
}
function ev_hop_details(array $hop, string $line): array {
    if (preg_match('/\bTLSv?1[._]?([0-3])\b/i', $line, $m)) $hop['tls']='1.'.$m[1];
    if (preg_match('/\b(?:cipher|tlscipher)\s*=\s*([A-Z0-9_-]+)/i', $line, $m)) $hop['cipher']=$m[1];
    $from = preg_split('/\s+by\s+/i', $line, 2)[0];
    if (preg_match_all('/[\[(\s]([0-9a-f:.]+)(?:%\d+)?[\])\s]/i', $from, $matches)) {
        foreach ($matches[1] as $candidate) if (filter_var($candidate,FILTER_VALIDATE_IP)) { $hop['ip']=$candidate; break; }
    }
    if (preg_match('/;\s*(.+)$/', $line, $m) && ($time=strtotime($m[1]))!==false) $hop['timestamp_utc']=gmdate('c',$time);
    if (preg_match('/\bwith\s+(ESMTPSA|ESMTPA|ESMTPS|ESMTP|SMTP|MAPI)\b/i',$line,$m)) {
        $hop['protocol']=strtoupper($m[1]);
        if (in_array($hop['protocol'],['ESMTPSA','ESMTPA'],true)) $hop['smtp_authenticated']='Reported';
    }
    return $hop;
}
