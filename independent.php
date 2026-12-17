<?php
require_once __DIR__.'/native_auth.php';
require_once __DIR__.'/dmarc.php';
require_once __DIR__.'/audit.php';
require_once __DIR__.'/reputation.php';
function independent_checks(array $headers, array $config, ?string $raw, ?string $ip, array $gateway=[]): array {
    $checks=[];
    $add=function($name,$status,$source,$detail) use (&$checks) { $checks[]=compact('name','status','source','detail'); };
    $received=$headers['received'][0] ?? '';
    $helo=$gateway['helo'] ?? null; $sender=$gateway['sender'] ?? null;
    // Only enable when the trusted ingress preserves the original SMTP envelope.
    if ($sender===null && $ip && !empty($config['trust_original_envelope'])) {
        if (preg_match('/^from\s+([a-z0-9.-]+)\s/i',$received,$m)) $helo=$m[1];
        $rp=$headers['return-path'] ?? [];
        if (count($rp)===1 && preg_match('/^<([^<>]*)>$/D',$rp[0],$m)) {
            if (!preg_match('/^SRS[01][=+-]/i',$m[1]) && ($m[1]==='' || filter_var($m[1],FILTER_VALIDATE_EMAIL))) $sender=$m[1];
        }
    }
    $result=auth_worker(['ip'=>$ip,'helo'=>$helo,'sender'=>$sender,'message'=>base64_encode($raw ?? '')],$config);
    $spf=$result['spf'] ?? ['status'=>'UNKNOWN','detail'=>$result['error'] ?? 'Original SMTP envelope unavailable'];
    $add('Independent SPF',$spf['status'],'Current DNS / SMTP evidence',$spf['detail']);
    $auditDomain=$spf['detail']['domain']??'';
    if ($auditDomain) { $audit=ev_spf_audit($auditDomain); $add('SPF configuration audit',$audit['issues']?'WARN':'INFO','Current DNS / static audit',$audit); }
    $dkim=$raw===null ? [['status'=>'UNKNOWN','detail'=>'Original message unavailable or oversized']] : ($result['dkim'] ?? [['status'=>'UNKNOWN','detail'=>$result['error'] ?? 'Worker unavailable']]);
    if (!$dkim) $dkim=[['status'=>'NONE','detail'=>'No DKIM signature']];
    foreach ($dkim as $d) $add('Independent DKIM',$d['status'],'Cryptographic check of delivered message',$d);
    $from=addresses($headers['from'][0] ?? '');
    $domain=count($headers['from'] ?? [])===1 && count($from)===1 ? substr(strrchr($from[0],'@'),1) : '';
    [$status,$detail]=ev_dmarc($domain,$spf,$dkim);
    $add('Independent DMARC',$status,'Direct / organizational DNS and alignment',$detail);
    if ($ip && filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE)) {
        foreach (array_slice($config['dnsbl_zones'] ?? [],0,10) as $zone) {
            if (str_contains($ip,':')) {
                if (!in_array($zone,$config['dnsbl_ipv6_zones']??[],true)) { $add('DNSBL '.$zone,'UNKNOWN','DNS','IPv6 support not configured for zone'); continue; }
                $prefix=implode('.',array_reverse(str_split(bin2hex(inet_pton($ip)))));
            } else $prefix=implode('.',array_reverse(explode('.',$ip)));
            $name=$prefix.'.'.$zone;
            $r=dns_records($name,DNS_A); $codes=array_column($r ?? [],'ip');
            $listed=array_filter($codes,fn($v)=>preg_match('/^127\.0\.0\.[2-9]$/D',$v));
            $add('DNSBL '.$zone,$listed?'WARN':'UNKNOWN','DNS',['responses'=>$codes,'note'=>'Provider-specific response codes and negative DNS answers require interpretation; empty response is not proof of clearance.']);
        }
        if (!empty($config['ip_info_enabled'])) {
            $lookup=ev_ip_ownership($ip,$config);
            $add('IP ownership',$lookup['info']?'INFO':'UNKNOWN',$lookup['source'],['information'=>$lookup['info']??null,'diagnostics'=>$lookup['diagnostics']??[]]);
        } else $add('IP ownership','INFO','Configuration','External lookup disabled');
    }
    return $checks;
}
