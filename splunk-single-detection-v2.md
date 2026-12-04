# Splunk Detection v2: Document / Download to LOLBin, with Follow-on Activity (single search)

One search. No macros, no lookups, no KV store, no admin rights. **Untested against live data**, so run the checks at the bottom first.

## What v2 adds over v1

1. **Follow-on activity in the same search.** It collects external network connections (Event 3), executable or script files written (Event 11) and DNS lookups (Event 22) made by the same `ProcessGuid` as the LOLBin, so you see what the LOLBin actually did, not just that it ran. This is done in one pass with `eventstats`, not another `join`.
2. **Four ancestor levels instead of three.**
3. **Filename-only fallback for the download link.** If the exact path does not match (file moved, or extracted from an archive), it tries to match on file name and labels the match `filename only`.
4. **More techniques covered** (odbcconf, ieexec, wuauclt, control.exe CPL, expand/extrac32/makecab/esentutl, ftp, schtasks, ntdsutil).

## Before you run it

1. Change `index=endpoint` and the `sourcetype` in the first line and in all six subsearches if yours differ.
2. Needs Sysmon Events 1, 3, 11, 15, 22. If Event 3 or 22 volume makes it slow, delete the `(EventCode=3 ...)` and `EventCode=22` parts of the first line and delete the three network/DNS lines marked `FOLLOW-ON`; everything else still works.
3. Time range: a few hours by hand, or scheduled every 5 minutes with earliest `-10m@m`, latest `-5m@m`.
4. Field check:

```
index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-1h
| stats count by EventCode
| append [ search index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-1h
    | stats count as total count(ProcessGuid) as guid count(ParentProcessGuid) as pguid count(OriginalFileName) as orig count(CommandLine) as cmd ]
```

Events 1, 3, 11, 15 and 22 should all appear, and `guid`, `pguid`, `orig` and `cmd` should be close to `total`.

## The detection

```
index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=1 OR (EventCode=3 Initiated=true) OR EventCode=22 OR (EventCode=11 TargetFilename IN ("*.exe","*.dll","*.scr","*.ps1","*.bat","*.cmd","*.vbs","*.vbe","*.js","*.jse","*.hta","*.wsf","*.msi","*.lnk","*.sct","*.xsl","*.dat")))
| eval conn=if(EventCode=3 AND NOT (cidrmatch("10.0.0.0/8",DestinationIp) OR cidrmatch("172.16.0.0/12",DestinationIp) OR cidrmatch("192.168.0.0/16",DestinationIp) OR cidrmatch("127.0.0.0/8",DestinationIp) OR cidrmatch("169.254.0.0/16",DestinationIp) OR match(DestinationIp,"^(::1|fe80:|f[cd][0-9a-f]{2}:)")),DestinationIp.":".DestinationPort,null())
| eval dropped=if(EventCode=11,TargetFilename,null())
| eval dnsq=if(EventCode=22,QueryName,null())
| eventstats values(conn) as net_conns values(dropped) as files_dropped values(dnsq) as dns_queries by ProcessGuid
| where EventCode=1
| eval img=lower(Image), cmd=lower(CommandLine), parent_image=lower(ParentImage), orig=lower(coalesce(OriginalFileName,""))
| eval exe_name=replace(replace(img,"^.*\\\\",""),"\.exe$","")
| eval orig_name=replace(orig,"\.(exe|dll)$","")
| eval bin=if(orig_name!="" AND orig_name!="-",orig_name,exe_name)
| eval renamed=if(orig_name!="" AND orig_name!="-" AND orig_name!=exe_name,1,0)
| eval hit=case(
    bin="certutil" AND match(cmd,"[-/](urlcache|verifyctl|decode|decodehex|encode)"), "45|T1105;T1140|certutil download/decode",
    bin="mshta" AND match(cmd,"https?://|javascript:|vbscript:|\.hta|about:|\.sct"), "60|T1218.005|mshta remote or inline script",
    bin="regsvr32" AND match(cmd,"[-/]i:|scrobj|https?://|\\\\\\\\[^\\\\]+\\\\"), "55|T1218.010|regsvr32 scriptlet or remote",
    bin="rundll32" AND match(cmd,"comsvcs[^ ]*[ ,]+(#?24|minidump|full)"), "85|T1003.001|rundll32 comsvcs LSASS dump",
    bin="rundll32" AND match(cmd,"javascript:|mshtml|https?://|advpack|setupapi|url\.dll|zipfldr|pcwutl|shdocvw|ieframe"), "55|T1218.011|rundll32 proxy execution",
    bin="bitsadmin" AND match(cmd,"[-/](transfer|addfile|setnotifycmdline|create)"), "50|T1197|bitsadmin transfer",
    bin="wmic" AND match(cmd,"process\s+call\s+create|[-/]node:|\.xsl|[-/]format:\s*\"?https?"), "50|T1047;T1220|wmic exec, remote node or XSL",
    bin="msiexec" AND match(cmd,"https?://|\\\\\\\\[^\\\\]+\\\\"), "50|T1218.007|msiexec remote MSI",
    match(bin,"^(wscript|cscript)$") AND match(cmd,"\.(js|jse|vbs|vbe|wsf|wsh)\b") AND match(cmd,"\\\\(users|programdata|temp|appdata|downloads|public)\\\\|https?://|\\\\\\\\"), "45|T1059.005;T1059.007|script host running user-path or remote script",
    bin="msbuild" AND match(cmd,"\.(xml|csproj|proj|targets)\b") AND match(cmd,"\\\\(users|programdata|temp|appdata|downloads|public)\\\\|https?://"), "55|T1127.001|msbuild building user-path project",
    match(bin,"^(installutil|regasm|regsvcs)$") AND match(cmd,"[-/]u\b|/logfile=|\\\\(users|programdata|temp|appdata|downloads|public)\\\\"), "50|T1218.004|.NET proxy execution",
    bin="cmstp" AND match(cmd,"[-/](s|ni|au)\b"), "55|T1218.003|cmstp INF execution",
    bin="mavinject" AND match(cmd,"/injectrunning"), "70|T1218.013|mavinject injection",
    bin="hh" AND match(cmd,"https?://|\.chm"), "45|T1218.001|hh.exe CHM or URL",
    bin="odbcconf" AND match(cmd,"[-/]a\s*\{?\s*regsvr|[-/]f\s+\S+\.rsp"), "50|T1218.008|odbcconf DLL load",
    bin="ieexec" AND match(cmd,"https?://"), "55|T1218|ieexec remote execution",
    bin="wuauclt" AND match(cmd,"updatedeploymentprovider|runhandlercomserver"), "55|T1218|wuauclt DLL proxy execution",
    bin="control" AND match(cmd,"\.cpl") AND match(cmd,"\\\\(users|programdata|temp|appdata|downloads|public)\\\\"), "45|T1218.002|control.exe loading user-path CPL",
    match(bin,"^(forfiles|pcalua)$") AND match(cmd,"[-/][ac]\b"), "40|T1202|indirect command execution",
    match(bin,"^(expand|extrac32|makecab|esentutl|replace)$") AND match(cmd,"https?://|\\\\\\\\[^\\\\]+\\\\|:[^\\\\ ]+\.(exe|dll|ps1)|/vss"), "40|T1105;T1564.004;T1003.003|file copy, ADS or VSS LOLBin",
    bin="ftp" AND match(cmd,"[-/]s:"), "40|T1105|ftp script download",
    bin="curl" AND match(cmd,"https?://") AND match(cmd,"-o\b|--output|-O\b|--remote-name|-T\b|--upload-file"), "30|T1105|curl download or upload",
    match(bin,"^(powershell|pwsh)$") AND match(cmd,"[-/](e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|invoke-expression|\biex\b|start-bitstransfer|amsiutils|[-/]w(indowstyle)?\s+h(idden)?"), "35|T1059.001|PowerShell download, encoded or hidden",
    bin="schtasks" AND match(cmd,"[-/]create") AND match(cmd,"\\\\(users|programdata|temp|appdata|downloads|public)\\\\|https?://"), "30|T1053.005|schtasks create pointing at user path or remote",
    bin="reg" AND match(cmd,"\bsave\b.*\b(sam|security|system)\b"), "70|T1003.002|reg save credential hives",
    bin="vssadmin" AND match(cmd,"delete\s+shadows"), "80|T1490|vssadmin shadow copy deletion",
    bin="ntdsutil" AND match(cmd,"\bifm\b|create\s+full"), "80|T1003.003|ntdsutil IFM dump",
    renamed=1 AND match(orig_name,"^(certutil|mshta|regsvr32|rundll32|bitsadmin|wmic|msiexec|cscript|wscript|msbuild|installutil|regasm|regsvcs|cmstp|powershell|pwsh)$"), "60|T1036.003|System binary running under another name",
    match(parent_image,"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad)\.exe$") AND match(bin,"^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild|certutil|bitsadmin|wmic|msiexec|installutil|regasm|regsvcs|cmstp|forfiles|pcalua|mavinject|curl|hh|schtasks)$"), "40|T1204.002;T1059|Document app spawned a shell or LOLBin"
  )
| where isnotnull(hit)
| eval base=tonumber(mvindex(split(hit,"|"),0)), mitre=mvindex(split(hit,"|"),1), technique=mvindex(split(hit,"|"),2)
| eventstats dc(host) as host_count by bin cmd
| eval p0_pguid=ParentProcessGuid
| join type=left max=1 p0_pguid [ search index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d@d
    | where match(lower(Image),"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad|explorer|cmd|powershell|pwsh|wscript|cscript|mshta|wmiprvse|wsmprovhost|chrome|msedge|firefox|brave|thunderbird|7zfm|winrar)\.exe$") OR match(lower(Image),"\\\\(appdata|temp|downloads|desktop|documents|programdata)\\\\|\\\\users\\\\public\\\\")
    | rename ProcessGuid AS p0_pguid, Image AS p1_img, CommandLine AS p1_cmd, ParentProcessGuid AS p1_pguid, User AS p1_user
    | fields p0_pguid p1_img p1_cmd p1_pguid p1_user ]
| join type=left max=1 p1_pguid [ search index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d@d
    | where match(lower(Image),"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad|explorer|cmd|powershell|pwsh|wscript|cscript|mshta|wmiprvse|wsmprovhost|chrome|msedge|firefox|brave|thunderbird|7zfm|winrar)\.exe$") OR match(lower(Image),"\\\\(appdata|temp|downloads|desktop|documents|programdata)\\\\|\\\\users\\\\public\\\\")
    | rename ProcessGuid AS p1_pguid, Image AS p2_img, CommandLine AS p2_cmd, ParentProcessGuid AS p2_pguid, User AS p2_user
    | fields p1_pguid p2_img p2_cmd p2_pguid p2_user ]
| join type=left max=1 p2_pguid [ search index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d@d
    | where match(lower(Image),"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad|explorer|cmd|powershell|pwsh|wscript|cscript|mshta|wmiprvse|wsmprovhost|chrome|msedge|firefox|brave|thunderbird|7zfm|winrar)\.exe$") OR match(lower(Image),"\\\\(appdata|temp|downloads|desktop|documents|programdata)\\\\|\\\\users\\\\public\\\\")
    | rename ProcessGuid AS p2_pguid, Image AS p3_img, CommandLine AS p3_cmd, ParentProcessGuid AS p3_pguid, User AS p3_user
    | fields p2_pguid p3_img p3_cmd p3_pguid p3_user ]
| join type=left max=1 p3_pguid [ search index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d@d
    | where match(lower(Image),"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad|explorer|cmd|powershell|pwsh|wscript|cscript|mshta|wmiprvse|wsmprovhost|chrome|msedge|firefox|brave|thunderbird|7zfm|winrar)\.exe$") OR match(lower(Image),"\\\\(appdata|temp|downloads|desktop|documents|programdata)\\\\|\\\\users\\\\public\\\\")
    | rename ProcessGuid AS p3_pguid, Image AS p4_img, CommandLine AS p4_cmd, ParentProcessGuid AS p4_pguid, User AS p4_user
    | fields p3_pguid p4_img p4_cmd p4_pguid p4_user ]
| eval l1=lower(p1_img), l2=lower(p2_img), l3=lower(p3_img), l4=lower(p4_img)
| eval opener_lvl=case(match(l1,"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad)\.exe$"),1, match(l2,"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad)\.exe$"),2, match(l3,"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad)\.exe$"),3, match(l4,"\\\\(winword|excel|powerpnt|onenote|outlook|msaccess|mspub|visio|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|wordpad)\.exe$"),4, true(),0)
| eval opener_img=case(opener_lvl=1,p1_img, opener_lvl=2,p2_img, opener_lvl=3,p3_img, opener_lvl=4,p4_img)
| eval opener_cmd=case(opener_lvl=1,p1_cmd, opener_lvl=2,p2_cmd, opener_lvl=3,p3_cmd, opener_lvl=4,p4_cmd)
| eval opener_user=case(opener_lvl=1,p1_user, opener_lvl=2,p2_user, opener_lvl=3,p3_user, opener_lvl=4,p4_user)
| eval opener_launcher=case(opener_lvl=1,p2_img, opener_lvl=2,p3_img, opener_lvl=3,p4_img)
| eval search_blob=coalesce(opener_cmd,"")." ".coalesce(CommandLine,"")." ".coalesce(p1_cmd,"")
| rex field=search_blob max_match=1 "(?i)\"(?<doc_q>(?:[a-z]:\\\\|\\\\\\\\)[^\"]+?\.(?:docm?|dotm?|docx|xlsm?|xlsb|xlsx|xlam|xll|pptm?|pptx|ppam|ppsm|one|pdf|rtf|lnk|iso|img|vhdx?|chm|hta|jse?|vbs|vbe|wsf|wsh|zip|rar|7z|html?|msi|xsl|sct|inf|cpl))\""
| rex field=search_blob max_match=1 "(?i)(?<doc_u>(?:[a-z]:\\\\|\\\\\\\\)[^\s\"]+?\.(?:docm?|dotm?|docx|xlsm?|xlsb|xlsx|xlam|xll|pptm?|pptx|ppam|ppsm|one|pdf|rtf|lnk|iso|img|vhdx?|chm|hta|jse?|vbs|vbe|wsf|wsh|zip|rar|7z|html?|msi|xsl|sct|inf|cpl))(?=\s|\"|$)"
| eval doc=coalesce(doc_q,doc_u), doc_lc=lower(doc), doc_name=lower(replace(doc,"^.*\\\\",""))
| join type=left max=1 host doc_lc [ search index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=15 earliest=-30d@d
    | rex field=TargetFilename "^(?<dl_path>.+?):(?<stream>[^:\\\\]+)$"
    | where lower(stream)="zone.identifier"
    | rex field=Contents "(?i)ZoneId=(?<zone_id>\d)"
    | rex field=Contents "(?i)ReferrerUrl=(?<referrer_url>\S+)"
    | rex field=Contents "(?i)HostUrl=(?<host_url>\S+)"
    | eval doc_lc=lower(dl_path), dl_by=Image, dl_time=_time
    | stats max(dl_time) as dl_time latest(dl_by) as dl_by latest(zone_id) as zone_id latest(referrer_url) as referrer_url latest(host_url) as host_url by host doc_lc ]
| join type=left max=1 host doc_name [ search index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=15 earliest=-30d@d
    | rex field=TargetFilename "^(?<dl_path>.+?):(?<stream>[^:\\\\]+)$"
    | where lower(stream)="zone.identifier"
    | rex field=Contents "(?i)ZoneId=(?<dl2_zone>\d)"
    | rex field=Contents "(?i)ReferrerUrl=(?<dl2_ref>\S+)"
    | rex field=Contents "(?i)HostUrl=(?<dl2_host_url>\S+)"
    | eval doc_name=lower(replace(dl_path,"^.*\\\\","")), dl2_by=Image, dl2_time=_time
    | stats max(dl2_time) as dl2_time latest(dl2_by) as dl2_by latest(dl2_zone) as dl2_zone latest(dl2_ref) as dl2_ref latest(dl2_host_url) as dl2_host_url by host doc_name ]
| eval dl_match=case(isnotnull(dl_time),"exact path", isnotnull(dl2_time),"filename only", true(),null())
| eval dl_time=coalesce(dl_time,dl2_time), dl_by=coalesce(dl_by,dl2_by), zone_id=coalesce(zone_id,dl2_zone), referrer_url=coalesce(referrer_url,dl2_ref), host_url=coalesce(host_url,dl2_host_url)
| eval risk=base
| eval risk=risk+case(opener_lvl=1,40, opener_lvl>=2,30, true(),0)
| eval risk=risk+if(zone_id="3",20,0)
| eval risk=risk+if(renamed=1,25,0)
| eval risk=risk+if(match(cmd,"https?://|\\\\\\\\[^\\\\]+\\\\"),10,0)
| eval risk=risk+if(match(cmd,"\\\\(users|programdata|temp|appdata|downloads|public)\\\\"),10,0)
| eval risk=risk+if(len(CommandLine)>400 OR match(cmd,"[a-z0-9+/]{100,}={0,2}") OR match(cmd,"\^.*\^.*\^"),10,0)
| eval risk=risk+if(match(lower(coalesce(p1_img,"")." ".coalesce(p2_img,"")." ".coalesce(p3_img,"")." ".coalesce(p4_img,"")),"wmiprvse|wsmprovhost"),15,0)
| eval risk=risk+if(isnotnull(dl_time) AND (_time-dl_time)<3600,5,0)
| eval risk=risk+if(isnotnull(net_conns),35,0)+if(isnotnull(files_dropped),25,0)+if(isnotnull(dns_queries),5,0)
| eval risk=risk+if(host_count<=2,10,0)-if(host_count>=50,10,0)
| where risk>=60
| eval chain=coalesce(replace(p4_img,"^.*\\\\","")." > ","").coalesce(replace(p3_img,"^.*\\\\","")." > ","").coalesce(replace(p2_img,"^.*\\\\","")." > ","").coalesce(replace(p1_img,"^.*\\\\","")." > ","").replace(Image,"^.*\\\\","")
| eval how_opened=case(isnull(opener_img),null(), match(lower(opener_launcher),"explorer\.exe$"),"double-clicked in Explorer", match(lower(opener_launcher),"outlook\.exe$"),"opened from Outlook", match(lower(opener_launcher),"(chrome|msedge|firefox|brave)\.exe$"),"opened from browser", isnotnull(opener_launcher),"launched by ".replace(opener_launcher,"^.*\\\\",""), true(),"launcher unknown")
| eval minutes_dl_to_exec=if(isnotnull(dl_time),round((_time-dl_time)/60,1),null())
| eval user=coalesce(opener_user,User)
| eval severity=case(risk>=100,"critical", risk>=80,"high", true(),"medium")
| eval process_tree=mvappend(
    if(isnotnull(p4_img),"4 up: ".p4_img." | ".substr(p4_cmd,1,200),null()),
    if(isnotnull(p3_img),"3 up: ".p3_img." | ".substr(p3_cmd,1,200),null()),
    if(isnotnull(p2_img),"2 up: ".p2_img." | ".substr(p2_cmd,1,200),null()),
    if(isnotnull(p1_img),"1 up: ".p1_img." | ".substr(p1_cmd,1,200),null()),
    "this: ".Image." | ".substr(CommandLine,1,300))
| table _time host user severity risk technique mitre chain how_opened doc dl_match dl_by zone_id referrer_url host_url minutes_dl_to_exec renamed host_count net_conns files_dropped dns_queries CommandLine process_tree ProcessGuid
| sort - risk
```

If you remove the Event 3 and 22 parts for speed, also delete these three lines: the `eval conn=...` line, the `eval dnsq=...` line, and the `+if(isnotnull(net_conns),35,0)` and `+if(isnotnull(dns_queries),5,0)` parts of the risk line (keep the file-drop part, or remove it too if you drop Event 11).

## Reading the output

| Column | Meaning |
|--------|---------|
| `user` | Account that ran the document app. This is who clicked. |
| `chain` | Full process tree, up to four ancestors, for example `explorer.exe > winword.exe > cmd.exe > certutil.exe` |
| `how_opened` | Double-clicked in Explorer, opened from Outlook, or opened from a browser |
| `doc` | Document or script path taken from the command lines |
| `dl_match` | `exact path` is strong. `filename only` is a lead, not proof. |
| `dl_by`, `referrer_url`, `host_url`, `zone_id` | Which process wrote the file, where it came from, and whether it carried the internet mark (`3`) |
| `net_conns` | External IP:port connections made by the LOLBin process |
| `files_dropped` | Executable or script files the LOLBin process wrote |
| `dns_queries` | Domains the LOLBin process looked up |
| `host_count` | Hosts that ran this exact command in the search window. Low is more suspicious. |

## Scoring

Start with the technique's own score (30 to 85), then add: document app is the direct parent +40, document app higher up +30, internet zone mark +20, renamed binary +25, URL or UNC path in command +10, user-writable path +10, long or obfuscated command +10, remote-execution parent +15, ran within an hour of download +5, **external network connection +35, executable or script dropped +25, DNS lookup +5**, seen on 2 or fewer hosts +10, seen on 50 or more hosts -10.

Alert at 60 or higher. 60 to 79 medium, 80 to 99 high, 100 and up critical.

## Tuning

Exclude known tools right after `| where isnotnull(hit)`. This is an example only, so verify the real parent path in your environment first:

```
| where NOT (bin="msiexec" AND match(parent_image,"\\\\ccmexec\.exe$"))
```

Exclude on binary and parent path together, never on binary alone. Run for a week at threshold 40 first and review the noisiest binary and parent pairs before turning alerting on.

## What it still cannot do

1. **Run fast on a big fleet.** It has six subsearches, and each `join` is capped at 50,000 rows and about 60 seconds. Use short time ranges and a `host=` filter. For production scale, the lookup-based version is the right design.
2. **See more than four parents.** Longer chains are cut off.
3. **See shortcut (`.lnk`) launches.** Sysmon does not record which shortcut started a process, so those chains begin at a shell with no document.
4. **Keep the internet mark through ISOs and archives.** Files extracted from them have no Zone.Identifier, so `zone_id` stays empty. The filename-only fallback helps but is weaker.
5. **See through a spoofed parent process**, process injection, or hollowing. Those need separate detections (for example, LOLBins making external connections on their own).
6. **Guarantee nothing is missed.** It covers the techniques listed, so new LOLBins and new arguments need rules added over time (the LOLBAS project is the place to check).

## Test it

1. Run the field check above.
2. Lab machine only: copy `certutil.exe` to `%TEMP%\svc_helper.exe` and run `%TEMP%\svc_helper.exe -urlcache -f http://<your-lab-server>/test.txt %TEMP%\test.txt`. You should see `renamed=1`, `net_conns` populated and a high score.
3. Open a downloaded test document that runs the same command from a macro. Office blocks macros in internet-marked files by default, so you may need `Unblock-File` on the test copy, and you should check the download columns separately.
