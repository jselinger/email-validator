<?php
function ev_recommendations(array $checks): array {
    $out=[];
    foreach ($checks as $c) {
        $n=$c['name']; $s=$c['status']; $d=$c['detail'];
        if ($n==='Independent SPF' && $s==='NONE') $out[]='Publish SPF for the original envelope domain, authorizing legitimate sending servers.';
        if ($n==='Independent DKIM' && $s==='NONE') $out[]='Enable DKIM signing on the outgoing mail server.';
        if ($n==='Independent DMARC' && $s==='NONE') $out[]='Publish an applicable DMARC policy after verifying aligned authentication.';
        if ($n==='Independent DMARC' && $s==='FAIL') $out[]='Correct SPF or DKIM alignment with the visible From domain.';
        if ($n==='Independent DMARC' && ($d['effective_policy']??null)==='none') $out[]='DMARC is monitoring only; consider enforcement after reviewing legitimate senders and reports.';
        if ($n==='MTA-STS DNS' && $s==='NOT FOUND') $out[]='Consider MTA-STS if compatible with your inbound mail provider.';
        if ($n==='TLS-RPT DNS' && $s==='NOT FOUND') $out[]='Consider TLS-RPT to receive transport failure reports.';
        if ($n==='Independent DKIM' && $s==='UNKNOWN') $out[]='Review independent DKIM diagnostics; UNKNOWN does not establish signature failure.';
        if ($n==='From-domain TXT' && is_array($d)) foreach (($d[1]??[]) as $rr) {
            if (preg_match('/^v=spf1\b.*\s~all(?:\s|$)/i',$rr['txt']??'')) $out[]='Consider SPF hard fail only after auditing all legitimate senders.';
        }
        if ($n==='DMARC' && $s==='FAIL') $out[]='Investigate the receiver-reported DMARC failure.';
    }
    return array_values(array_unique($out));
}
function ev_report_group(string $name): string {
    if (str_starts_with($name,'Exclaimer') || in_array($name,['Infrastructure','Infrastructure evidence'])) return 'Sending server and delivery';
    if ($name==='Authentication history' || in_array($name,['SPF','DKIM','DMARC','ARC','Independent SPF','Independent DKIM','Independent DMARC'])) return 'Authentication';
    if (in_array($name,['Sending IP','Sending IP / reverse DNS','Reverse DNS','Forward-confirmed rDNS','Delivery hop','SRS forwarding','IP ownership','Email client','Message language'])) return 'Sending server and delivery';
    if (str_contains($name,'antispam') || $name==='Microsoft sender AD check' || str_starts_with($name,'Mimecast') || $name==='SpamAssassin' || str_starts_with($name,'DNSBL ')) return 'Spam and reputation';
    if ($name==='SPF configuration audit' || str_contains($name,'DNS') || str_starts_with($name,'From-domain') || str_starts_with($name,'DKIM ')) return 'Domain security';
    return 'Additional headers';
}
function ev_report_text(array $checks): string {
    $groups=[]; foreach ($checks as $c) $groups[ev_report_group($c['name'])][]=$c;
    $text=''; foreach ($groups as $name=>$rows) {
        if ($name==='Additional headers') continue;
        $text.="\n$name\n".str_repeat('-',strlen($name))."\n";
        foreach ($rows as $c) {
            $text.=$c['name'].': '.$c['status'].' ('.$c['source'].')';
            if ($c['name']==='SpamAssassin' && is_array($c['detail'])) $text.=' — '.$c['detail']['score'].' / '.$c['detail']['threshold'];
            if ($c['name']==='Sending IP' && is_string($c['detail'])) $text.=' — '.$c['detail'];
            $text.="\n";
        }
    }
    foreach (ev_recommendations($checks) as $rec) $text.="\nRecommendation: $rec\n";
    return $text;
}

// Presentation-only enrichment: also works with previously saved reports.
function ev_report_enrich(array $checks): array {
    $providers = [];
    $patterns = ['Microsoft 365'=>'outlook\.com|office365\.com', 'Mimecast'=>'mimecast\.com', 'Exclaimer'=>'exclaimer\.net', 'HubSpot'=>'hubspotemail\.net', 'Salesforce'=>'salesforce\.com', 'ServiceNow'=>'service-now\.com', 'Google'=>'google\.com|googlemail\.com', 'Pair Networks'=>'pair\.com'];
    foreach ($checks as &$c) {
        $n = $c['name']; $d = $c['detail'];
        if ($n === 'IP ownership' && is_array($d) && preg_match('/^(AS\d+)\s+(.+)$/', $d['information']['org'] ?? '', $m)) {
            $c['detail']['information']['ASN'] = $m[1];
            $c['detail']['information']['Organization'] = $m[2];
        }
        if ($n === 'Microsoft 365 antispam' && is_array($d)) {
            $labels = ['SCL'=>'Spam confidence level','BCL'=>'Bulk complaint level','SFV'=>'Spam filtering verdict','CIP'=>'Connecting IP','DIR'=>'Direction','CAT'=>'Threat category','IPV'=>'IP filtering verdict','PTR'=>'Reported reverse DNS','H'=>'Reported hostname','CTRY'=>'Country','LANG'=>'Language'];
            foreach ($labels as $key=>$label) if (array_key_exists($key,$d)) { unset($c['detail'][$key]); $c['detail'][$key.' — '.$label]=$d[$key]; }
        }
        if ($n === 'SpamAssassin' && is_array($d)) {
            $rules=['HTML_MESSAGE'=>'HTML content present','HTML_FONT_LOW_CONTRAST'=>'Low contrast HTML text','SPF_HELO_PASS'=>'HELO SPF passed','SPF_NONE'=>'Filter reported no SPF policy','DKIM_SIGNED'=>'DKIM signature present','DKIM_VALID'=>'Filter verified a DKIM signature','KAM_DMARC_STATUS'=>'DMARC-related rule; exact meaning depends on installed ruleset'];
            foreach (($d['rules'] ?? []) as $rule) $c['detail']['Rule descriptions'][$rule]=$rules[$rule]??'Description unavailable for this ruleset';
        }
        if ($n === 'Independent DMARC' && is_array($d) && is_string($d['policy']??null)) {
            $labels=['v'=>'Version','p'=>'Domain policy','sp'=>'Subdomain policy','rua'=>'Aggregate report destinations','ruf'=>'Failure report destinations','fo'=>'Failure reporting options','adkim'=>'DKIM alignment mode','aspf'=>'SPF alignment mode','pct'=>'Policy percentage'];
            foreach (explode(';',$d['policy']) as $tag) { $parts=explode('=',trim($tag),2); if(count($parts)===2) $c['detail']['Policy tags'][$parts[0].' — '.($labels[$parts[0]]??'Other tag')]=trim($parts[1]); }
        }
        $source = match($n) {'Delivery hop'=>'Observed header (not proof of provider identity)','SPF configuration audit'=>'Published SPF reference','From-domain MX'=>'Published MX reference',default=>null};
        if ($source) { $value=json_encode($d); foreach($patterns as $provider=>$pattern) if(preg_match('/'.$pattern.'/i',$value)) $providers[$provider][$source]=true; }
    }
    unset($c);
    if ($providers) { foreach($providers as &$sources) $sources=array_keys($sources); unset($sources); $checks[]=['name'=>'Infrastructure evidence','status'=>'INFO','source'=>'Header and DNS references','detail'=>$providers]; }
    return $checks;
}
