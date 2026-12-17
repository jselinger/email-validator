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
    if (str_starts_with($name,'Exclaimer') || $name==='Infrastructure') return 'Sending server and delivery';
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
