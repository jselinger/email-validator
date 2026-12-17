<?php
// Conservative SPF subset: unsupported mechanisms never produce a false pass.
function ev_cidr(string $ip,string $net,?int $bits=null): bool {
    $a=@inet_pton($ip); $b=@inet_pton($net);
    if ($a===false || $b===false || strlen($a)!==strlen($b)) return false;
    $bits ??= strlen($a)*8;
    if ($bits<0 || $bits>strlen($a)*8) return false;
    for ($i=0;$i<$bits;$i++) if ((ord($a[intdiv($i,8)]) & (128>>($i%8))) !== (ord($b[intdiv($i,8)]) & (128>>($i%8)))) return false;
    return true;
}
function ev_spf(string $ip,string $domain,int &$budget,array &$trace,array $stack=[]): string {
    $domain=strtolower($domain);
    if (in_array($domain,$stack,true) || count($stack)>10) return 'PERMERROR';
    $stack[]=$domain; $trace[]=$domain;
    $r=dns_records($domain,DNS_TXT);
    if ($r===null) return 'TEMPERROR';
    $records=array_values(array_filter(array_column($r,'txt'),fn($v)=>preg_match('/^v=spf1(?:\s|$)/i',$v)));
    if (!$records) return 'NONE';
    if (count($records)!==1) return 'PERMERROR';
    $redirect=null;
    foreach (array_slice(preg_split('/\s+/',trim($records[0])),1) as $term) {
        $trace[]=$term; $q='+';
        if (str_contains('+-~?',$term[0])) { $q=$term[0]; $term=substr($term,1); }
        if (str_starts_with($term,'redirect=')) { if ($redirect!==null) return 'PERMERROR'; $redirect=substr($term,9); continue; }
        if (str_contains($term,'=')) continue;
        if (str_contains($term,'%')) {
            $macroIp = str_contains($ip, ':') ? implode('.', str_split(bin2hex(inet_pton($ip)))) : $ip;
            $term = str_replace(['%{i}','%{d}'], [$macroIp,$domain], $term);
            if (str_contains($term,'%')) return 'UNKNOWN';
        }
        $match=false;
        if ($term==='all') $match=true;
        elseif (preg_match('~^ip([46]):([^/]+)(?:/(\d+))?$~D',$term,$m)) {
            $flag=$m[1]==='4'?FILTER_FLAG_IPV4:FILTER_FLAG_IPV6;
            if (!filter_var($m[2],FILTER_VALIDATE_IP,$flag) || (isset($m[3]) && (int)$m[3]>($m[1]==='4'?32:128))) return 'PERMERROR';
            $match=ev_cidr($ip,$m[2],isset($m[3])?(int)$m[3]:null);
        } elseif (preg_match('~^(a|mx)(?::([^/]+))?(?:/(\d+))?(?://(\d+))?$~iD',$term,$m)) {
            if (++$budget>10) return 'PERMERROR';
            $host=($m[2]??'')!==''?$m[2]:$domain;
            $v6=str_contains($ip,':');
            $bits=$v6?(($m[4]??'')!==''?(int)$m[4]:128):(($m[3]??'')!==''?(int)$m[3]:32);
            if ((isset($m[3]) && (int)$m[3]>32) || (isset($m[4]) && (int)$m[4]>128)) return 'PERMERROR';
            $hosts=[$host];
            if (strtolower($m[1])==='mx') {
                $mx=dns_records($host,DNS_MX); if ($mx===null) return 'TEMPERROR';
                $hosts=array_column($mx,'target'); if (count($hosts)>10) return 'PERMERROR';
            }
            foreach ($hosts as $target) {
                $rr=dns_records(rtrim($target,'.'),$v6?DNS_AAAA:DNS_A); if ($rr===null) return 'TEMPERROR';
                if (!$rr) return 'UNKNOWN'; // Conservative until void lookup accounting is complete.
                foreach ($rr as $record) {
                    $address=$record[$v6?'ipv6':'ip']??''; $trace[]=$target.' -> '.$address;
                    if (ev_cidr($ip,$address,$bits)) $match=true;
                }
            }
        } elseif (preg_match('/^exists:([a-z0-9.-]+)$/iD',$term,$m)) {
            if (++$budget>10) return 'PERMERROR';
            $rr=dns_records($m[1],DNS_A);
            if ($rr===null) return 'TEMPERROR';
            if (!$rr) return 'UNKNOWN'; // Void lookup accounting remains incomplete.
            $match=(bool)array_column($rr,'ip');
        } elseif (preg_match('/^include:(.+)$/D',$term,$m)) {
            if (++$budget>10) return 'PERMERROR';
            $s=ev_spf($ip,$m[1],$budget,$trace,$stack);
            if ($s==='NONE') return 'PERMERROR';
            if (in_array($s,['UNKNOWN','TEMPERROR','PERMERROR'],true)) return $s;
            $match=$s==='PASS';
        } else return 'UNKNOWN';
        if ($match) return ['+'=>'PASS','-'=>'FAIL','~'=>'SOFTFAIL','?'=>'NEUTRAL'][$q];
    }
    if ($redirect!==null) { if (++$budget>10) return 'PERMERROR'; if (str_contains($redirect,'%')) return 'UNKNOWN'; $s=ev_spf($ip,$redirect,$budget,$trace,$stack); return $s==='NONE'?'PERMERROR':$s; }
    return 'NEUTRAL';
}
function ev_tags(string $s): ?array {
    $out=[]; foreach(explode(';',$s) as $part) { if(trim($part)==='') continue; if(!preg_match('/^\s*([a-zA-Z][a-zA-Z0-9_]*)\s*=\s*(.*?)\s*$/sD',$part,$m)||isset($out[$m[1]])) return null; $out[$m[1]]=$m[2]; } return $out;
}
function ev_header_canon(string $line,string $mode): string {
    if ($mode==='simple') return $line;
    [$name,$value]=explode(':',$line,2);
    return strtolower($name).':'.trim(preg_replace('/[ \t]+/',' ',preg_replace('/\r\n(?=[ \t])/','',$value))," \t");
}
function ev_dkim(string $raw): array {
    $parts=explode("\r\n\r\n",$raw,2); if(count($parts)!==2) return [['status'=>'UNKNOWN','detail'=>'Original CRLF message unavailable']];
    [$head,$body]=$parts; if(preg_match('/(?<!\r)\n|\r(?!\n)/',$raw)) return [['status'=>'UNKNOWN','detail'=>'Noncanonical line endings']];
    $lines=preg_split('/\r\n(?![ \t])/',$head); $out=[];
    foreach($lines as $idx=>$line) {
        if(!preg_match('/^DKIM-Signature:/i',$line)) continue;
        $t=ev_tags(preg_replace('/\r\n[ \t]+/',' ',substr($line,strpos($line,':')+1)));
        $d=['status'=>'UNKNOWN','domain'=>strtolower($t['d']??''),'detail'=>'Unsupported or malformed signature'];
        $out[]=&$d;
        if (!$t || array_diff(['v','a','b','bh','d','s','h'],array_keys($t)) || $t['v']!=='1' || isset($t['l'])) { unset($d); continue; }
        if ((isset($t['t']) && !ctype_digit($t['t'])) || (isset($t['x']) && (!ctype_digit($t['x']) || (int)$t['x'] < time() || (isset($t['t']) && (int)$t['x'] <= (int)$t['t'])))) {
            $d['detail']='Invalid or expired signature timestamp'; unset($d); continue;
        }
        $d['selector']=$t['s'];
        $identity=$t['i']??('@'.$t['d']);
        $identityDomain=strtolower(substr(strrchr($identity,'@')?:'@',1));
        $signingDomain=strtolower($t['d']);
        if ($identityDomain!==$signingDomain && !str_ends_with($identityDomain,'.'.$signingDomain)) { $d['detail']='Signing identity outside signing domain'; unset($d); continue; }
        if (isset($t['q']) && !in_array('dns/txt',explode(':',$t['q']),true)) { $d['detail']='Unsupported key query method'; unset($d); continue; }
        $d['identity']=$identity;
        $d['diagnostics']=['Required tags'=>'PASS','Identity domain'=>'PASS']; $d['algorithm']=$t['a']; $d['canonicalization']=$t['c'] ?? 'simple/simple';
        $c=explode('/',$t['c']??'simple/simple'); $hc=$c[0]; $bc=$c[1]??'simple';
        if (!in_array($hc,['simple','relaxed'],true)||!in_array($bc,['simple','relaxed'],true)||!in_array($t['a'],['rsa-sha256','ed25519-sha256'],true)) { $d['detail']='Unsupported algorithm or canonicalization'; unset($d); continue; }
        $d['diagnostics']['Algorithm and canonicalization']='PASS';
        $b=$body; if($bc==='relaxed') { $b=preg_replace('/[ \t]+(?=\r\n|$)/','',$b); $b=preg_replace('/[ \t]+/',' ',$b); }
        $b=rtrim($b,"\r\n"); $b=$b===''&&$bc==='relaxed'?'':$b."\r\n";
        if (!hash_equals(base64_encode(hash('sha256',$b,true)),preg_replace('/\s+/','',$t['bh']))) { $d['detail']='Body hash mismatch; delivered message may have changed'; unset($d); continue; }
        $d['diagnostics']['Body hash']='PASS';
        $names=array_map(fn($x)=>strtolower(trim($x)),explode(':',$t['h'])); if(!in_array('from',$names,true)) { unset($d); continue; }
        $used=[$idx=>true]; $signed=''; foreach($names as $name) { for($j=count($lines)-1;$j>=0;$j--) { if(!isset($used[$j])&&strtolower(strtok($lines[$j],':'))===$name) { $used[$j]=true; $signed.=ev_header_canon($lines[$j],$hc)."\r\n"; break; } } }
        $empty=preg_replace('/([:;][ \t\r\n]*b[ \t\r\n]*=)[^;]*/i','$1',$line,1); $signed.=ev_header_canon($empty,$hc);
        $d['diagnostics']['Signed header reconstruction']='Completed';
        $r=dns_records($t['s'].'._domainkey.'.$t['d'],DNS_TXT); $keys=[]; foreach($r??[] as $record) { $k=ev_tags($record['txt']??''); if(isset($k['p'])) $keys[]=$k; }
        if(count($keys)!==1) { $d['detail']='Missing or ambiguous key'; unset($d); continue; }
        $k=$keys[0]; $pk=preg_replace('/\s+/','',$k['p']); $sig=base64_decode(preg_replace('/\s+/','',$t['b']),true);
        $flags=array_map('trim',explode(':',$k['t']??''));
        $hashes=array_map('trim',explode(':',$k['h']??'sha256'));
        $services=array_map('trim',explode(':',$k['s']??'*'));
        $d['key_flags']=$flags;
        $d['key_type']=$k['k']??'rsa';
        $d['diagnostics']['DNS key']='Found';
        $error=null;
        if (!$pk) $error='Public key revoked or empty';
        elseif (!$sig || base64_decode($pk,true)===false) $error='Invalid base64 key or signature';
        elseif (isset($k['v']) && $k['v']!=='DKIM1') $error='Unsupported key version';
        elseif (!in_array('sha256',$hashes,true)) $error='Key prohibits SHA-256';
        elseif (!in_array('*',$services,true) && !in_array('email',$services,true)) $error='Key prohibits email service';
        elseif (in_array('s',$flags,true) && $identityDomain!==$signingDomain) $error='Strict key identity restriction violated';
        elseif ($d['key_type']!==explode('-',$t['a'])[0]) $error='Key algorithm mismatch';
        if ($error!==null) { $d['detail']=$error; $d['diagnostics']['Key restrictions']=$error; unset($d); continue; }
        $d['diagnostics']['Key restrictions']='PASS';
        $d['testing_key']=in_array('y',$flags,true);
        $ok=false;
        if($t['a']==='rsa-sha256'&&($k['k']??'rsa')==='rsa'&&function_exists('openssl_verify')) { $pub=@openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n".chunk_split($pk,64,"\n")."-----END PUBLIC KEY-----"); if($pub && openssl_pkey_get_details($pub)['bits']>=1024) $ok=openssl_verify($signed,$sig,$pub,OPENSSL_ALGO_SHA256)===1; }
        elseif($t['a']==='ed25519-sha256'&&($k['k']??'')==='ed25519'&&function_exists('sodium_crypto_sign_verify_detached')) { $key=base64_decode($pk,true); if($key!==false&&strlen($key)===32&&strlen($sig)===64) $ok=sodium_crypto_sign_verify_detached($sig,hash('sha256',$signed,true),$key); }
        $d['diagnostics']['Cryptographic verification']=$ok?'PASS':'Not verified';
        $d['status']=$ok?'PASS':'UNKNOWN'; $d['detail']=$ok?'Delivered message signature verified':'Signature not verified'; unset($d);
    }
    return $out;
}
function auth_worker(array $request,array $config): array {
    $sender=$request['sender']; $ip=$request['ip']; $helo=$request['helo']; $trace=[];$budget=0;
    $domain=$sender===null?'':($sender===''?($helo??''):substr(strrchr($sender,'@'),1));
    $status=$ip&&$domain?ev_spf($ip,$domain,$budget,$trace):'UNKNOWN';
    return ['spf'=>['status'=>$status,'detail'=>['domain'=>$domain,'trace'=>$trace,'lookup_terms'=>$budget,'note'=>'Partial SPF evaluator; unsupported mechanisms return UNKNOWN']],'dkim'=>ev_dkim(base64_decode($request['message']))];
}
