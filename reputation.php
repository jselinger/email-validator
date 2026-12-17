<?php
function ev_ip_ownership(string $ip,array $config): array {
    $diag=[]; $pdo=null; $cached=null;
    if (!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE) || $ip==='255.255.255.255') return ['source'=>'Local validation','info'=>null,'diagnostics'=>['IP not eligible']];
    $ip=inet_ntop(inet_pton($ip));
    try {
        $pdo=db(); $q=$pdo->prepare('SELECT raw_json,last_lookup FROM EMAILV_ip_cache WHERE ip_address=?'); $q->execute([$ip]); $cached=$q->fetch();
        if ($cached) {
            $pdo->prepare('UPDATE EMAILV_ip_cache SET last_seen=UTC_TIMESTAMP() WHERE ip_address=?')->execute([$ip]);
            $diag['last_lookup']=$cached['last_lookup'];
            if (strtotime($cached['last_lookup'].' UTC')>time()-86400*max(1,(int)($config['ip_cache_days']??7))) return ['source'=>'MySQL cache','info'=>json_decode($cached['raw_json'],true),'diagnostics'=>$diag+['cache'=>'Fresh']];
        }
        $diag['cache']=$cached?'Expired':'Miss';
    } catch (Throwable $e) { $pdo=null; $diag['cache']='Database unavailable (SQLSTATE '.$e->getCode().')'; }
    $provider=($config['ip_info_provider']??'ipinfo')==='rdap'?'rdap':'ipinfo';
    // RDAP uses a fixed HTTPS bootstrap service; redirects are deliberately disabled.
    $url=$provider==='rdap'?'https://rdap.arin.net/registry/ip/'.rawurlencode($ip):'https://ipinfo.io/'.rawurlencode($ip).'/json';
    $headers=['Accept: application/json'];
    if ($provider==='ipinfo' && !empty($config['ip_info_token'])) $headers[]='Authorization: Bearer '.str_replace(["\r","\n"],'',$config['ip_info_token']);
    $start=microtime(true); $raw=false; $status=0;
    if (function_exists('curl_init')) {
        $ch=curl_init($url); curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT=>3,CURLOPT_TIMEOUT=>8,CURLOPT_HTTPHEADER=>$headers,CURLOPT_FOLLOWLOCATION=>false]);
        $raw=curl_exec($ch); $status=curl_getinfo($ch,CURLINFO_HTTP_CODE); $diag['curl_errno']=curl_errno($ch); curl_close($ch);
    } else {
        $ctx=stream_context_create(['http'=>['timeout'=>8,'follow_location'=>0,'ignore_errors'=>true,'header'=>implode("\r\n",$headers)]]);
        $raw=@file_get_contents($url,false,$ctx,0,262144);
        if (preg_match('/\s(\d{3})\s/',$http_response_header[0]??'',$m)) $status=(int)$m[1];
        $diag['transport']='PHP HTTPS stream';
    }
    $diag['http_status']=$status; $diag['duration_ms']=round((microtime(true)-$start)*1000);
    $info=is_string($raw)?json_decode($raw,true):null;
    if ($provider==='rdap' && is_array($info) && isset($info['handle'])) $info=['org'=>$info['name']??$info['handle'],'country'=>$info['country']??null,'rdap'=>$info];
    if ($status!==200 || !is_array($info) || !isset($info['org'])) {
        $diag['error']=match($status){401,403=>'Authentication or access denied',429=>'Rate limited',0=>'HTTPS connection failed',301,302,307,308=>'Redirect not followed',default=>'Unexpected response or missing organization'};
        return ['source'=>$provider.' HTTPS'.($cached?' (stale cache)':''),'info'=>$cached?json_decode($cached['raw_json'],true):null,'diagnostics'=>$diag];
    }
    if ($pdo) try {
        $pdo->prepare('INSERT INTO EMAILV_ip_cache(ip_address,hostname,organization,country,raw_json) VALUES(?,?,?,?,?) ON DUPLICATE KEY UPDATE hostname=VALUES(hostname),organization=VALUES(organization),country=VALUES(country),raw_json=VALUES(raw_json),last_seen=UTC_TIMESTAMP(),last_lookup=UTC_TIMESTAMP()')->execute([$ip,$info['hostname']??null,$info['org'],$info['country']??null,json_encode($info)]);
        $diag['cache_write']='Success';
    } catch (Throwable $e) { $diag['cache_write']='Failed (SQLSTATE '.$e->getCode().')'; }
    return ['source'=>$provider.' HTTPS','info'=>$info,'diagnostics'=>$diag];
}
