<?php
// Bounded static SPF audit, separate from actual message evaluation.
function ev_spf_audit(string $domain): array {
    $count=0; $nodes=0; $issues=[]; $notices=[]; $cache=[];
    $walk=function($host,$stack=[]) use (&$walk,&$count,&$nodes,&$issues,&$notices,&$cache) {
        $host=strtolower(rtrim($host,'.'));
        if (++$nodes>64 || count($stack)>12) { $issues[]='Audit traversal limit reached'; return []; }
        if (in_array($host,$stack,true)) { $issues[]="Circular reference: $host"; return []; }
        $stack[]=$host;
        if (!array_key_exists($host,$cache)) $cache[$host]=dns_records($host,DNS_TXT);
        $rr=$cache[$host];
        if ($rr===null) { $issues[]="DNS lookup failed: $host"; return []; }
        $records=array_values(array_filter(array_column($rr,'txt'),fn($s)=>preg_match('/^v=spf1(?:\s|$)/i',$s)));
        if (count($records)!==1) { $issues[]="$host: ".count($records).' SPF records'; return []; }
        $out=[]; $seen=[];
        foreach (array_slice(preg_split('/\s+/',trim($records[0])),1) as $term) {
            $t=ltrim($term,'+-~?'); $children=[];
            if (isset($seen[$term])) $issues[]="Duplicate term at $host: $term";
            $seen[$term]=true;
            if (preg_match('/^(include:|redirect=|a(?:[:\/]|$)|mx(?:[:\/]|$)|ptr(?:[:]|$)|exists:)/i',$t)) ++$count;
            if (str_contains($t,'%')) { $notices[]="Sender-dependent macro not evaluated by static audit: $term"; }
            elseif (preg_match('/^(?:include:|redirect=)(.+)$/i',$t,$m)) $children=$walk($m[1],$stack);
            elseif ($t==='all' && ($term==='all'||$term==='+all')) $issues[]="Permissive all at $host";
            elseif (!preg_match('/^(?:all$|ip[46]:|a(?:[:\/]|$)|mx(?:[:\/]|$)|ptr(?:[:]|$)|exists:|[a-z][a-z0-9_.-]*=)/i',$t)) $issues[]="Unrecognized term: $term";
            $out[]=['term'=>$term,'children'=>$children];
        }
        return $out;
    };
    $tree=$walk($domain);
    if ($count===9 || $count===10) $issues[]='Potential DNS term count near or at limit.';
    if ($count>10) $issues[]='Potential DNS term count exceeds 10; actual evaluation may stop earlier.';
    return ['domain'=>$domain,'potential_lookup_terms'=>$count,'issues'=>array_values(array_unique($issues)),'tree'=>$tree,'notices'=>array_values(array_unique($notices)),'note'=>'Static bounded audit; not a complete syntax, address, macro or runtime lookup-limit validator.'];
}
