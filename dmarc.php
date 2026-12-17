<?php
// Bundled PSL snapshot; ASCII domains only. Unknown suffixes are not guessed.
function ev_org(string $domain): ?string {
    static $rules=null;
    if ($rules===null) {
        $rules=[];
        foreach (file(__DIR__.'/public_suffix_list.dat', FILE_IGNORE_NEW_LINES|FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            if (!str_starts_with($line,'//')) $rules[strtolower(trim($line))]=true;
        }
    }
    $parts=explode('.',strtolower($domain)); $n=count($parts); $best=0;
    for ($i=0;$i<$n;$i++) {
        $suffix=implode('.',array_slice($parts,$i));
        if (isset($rules['!'.$suffix])) { $best=$n-$i-1; break; }
        if (isset($rules[$suffix])) $best=max($best,$n-$i);
        if ($i>0 && isset($rules['*.'.$suffix])) $best=max($best,$n-$i+1);
    }
    return $best>0 && $n>$best ? implode('.',array_slice($parts,-$best-1)) : null;
}
function ev_align(string $a,string $b,string $mode): ?bool {
    if (!$a || !$b) return null;
    if (strtolower($a)===strtolower($b)) return true;
    if ($mode==='s') return false;
    $x=ev_org($a); $y=ev_org($b);
    return $x && $y ? $x===$y : null;
}
function ev_dmarc(string $domain,array $spf,array $dkim): array {
    $detail=['domain'=>$domain,'policy_domain'=>null,'policy'=>null,'spf_alignment'=>null,'dkim_alignment'=>null];
    if (!$domain) return ['UNKNOWN',$detail+['note'=>'Missing or ambiguous From domain']];
    $org=ev_org($domain); $targets=[$domain]; if ($org && $org!==$domain) $targets[]=$org;
    foreach ($targets as $target) {
        $r=dns_records('_dmarc.'.$target,DNS_TXT);
        if ($r===null) return ['TEMPERROR',$detail];
        $p=array_values(array_filter(array_column($r,'txt'),fn($s)=>preg_match('/^v=DMARC1\s*(?:;|$)/i',$s)));
        if (!$p) continue;
        $detail['policy_domain']=$target; $detail['policy']=$p;
        $tags=ev_tags($p[0]);
        if (count($p)!==1 || !$tags || !in_array($tags['p']??'',['none','quarantine','reject'],true) || (isset($tags['sp'])&&!in_array($tags['sp'],['none','quarantine','reject'],true)) || !in_array($tags['aspf']??'r',['r','s'],true) || !in_array($tags['adkim']??'r',['r','s'],true)) return ['PERMERROR',$detail];
        $detail['effective_policy']=$target!==$domain?($tags['sp']??$tags['p']):$tags['p'];
        $detail['spf_alignment']=ev_align($spf['detail']['domain']??'',$domain,$tags['aspf']??'r');
        $uncertain=in_array($spf['status'],['UNKNOWN','TEMPERROR','PERMERROR'],true) || ($spf['status']==='PASS' && $detail['spf_alignment']===null);
        $pass=$spf['status']==='PASS' && $detail['spf_alignment']===true;
        foreach ($dkim as $d) {
            $a=ev_align($d['domain']??'',$domain,$tags['adkim']??'r');
            if ($d['status']==='PASS' && $a===true) { $pass=true; $detail['dkim_alignment']=true; }
            elseif ($d['status']==='PASS' && $a===false && $detail['dkim_alignment']!==true) $detail['dkim_alignment']=false;
            if (in_array($d['status'],['UNKNOWN','TEMPERROR','PERMERROR'],true) || ($d['status']==='PASS' && $a===null)) $uncertain=true;
        }
        return [$pass?'PASS':($uncertain?'UNKNOWN':'FAIL'),$detail];
    }
    return [$org?'NONE':'UNKNOWN',$detail+['note'=>'No applicable policy found in checked domains']];
}
