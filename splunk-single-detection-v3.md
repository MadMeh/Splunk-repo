# Splunk Detection v3: Document / Download to LOLBin (single search)

One search. No macros, lookups, KV store or admin rights. **Still untested against live data.** Start with the check in "Run this first".

## Why you got zero hits (my bug, fixed here)

Versions 1 and 2 filtered on `sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"`. In Splunk's own Sysmon data-source documentation and test datasets, that string is the **`source`**, and the **`sourcetype`** is `XmlWinEventLog` (some of their datasets show it lowercase, `xmlwineventlog`). So the first line matched nothing, which is why even `index=*` returned zero rows. v3 filters on `source=` instead.

## Run this first

```
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h
| stats count by index, sourcetype, EventCode
```

You should see `EventCode` 1 (and ideally 3, 11, 15, 22) with a count. Then replace `index=*` with your real index in **all seven places** it appears in the detection below (first line plus six subsearches). `index=*` works but is slow.

If that returns nothing, try the variants in this order, and tell me which one works:

```
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=-24h | stats count by index, source, sourcetype
index=* sourcetype=*sysmon* earliest=-24h | stats count by index, source, sourcetype
index=* "Microsoft-Windows-Sysmon" earliest=-24h | stats count by index, source, sourcetype
```

If events appear but fields like `Image` and `CommandLine` are empty, the data is not rendered as XML. In the forwarder's `inputs.conf` the Sysmon stanza needs `renderXml = true`, and the Splunk Add-on for Sysmon must be installed on the search head.

## What changed from v2, and where each idea came from

| Change | Source of the idea |
|--------|--------------------|
| Filter on `source=`, not `sourcetype=` | Splunk's Sysmon EventID 1 data source page and ESCU test datasets on research.splunk.com |
| Office parent list widened to include `eqnedt32`, `fltldr`, `wordview`, `graph`, `winproj`, `onenotem`, `onenoteim`, `onenoteviewer`, `excelcnv` | Splunk ESCU `office_product_spawn_cmd_process.yml`, SigmaHQ `proc_creation_win_office_susp_child_processes.yml`, Elastic "Suspicious MS Office Child Process" |
| Office child list widened with `certoc`, `msdt`, `msxsl`, `appvlp`, `javaw`, `mftrace`, `microsoft.workflow.compiler`, `workfolders`, `verclsid`, `bash`, `wsl`, `xwizard`, `atbroker`, `bginfo`, `cdb`, `csi`, `dnx`, `dsget` | SigmaHQ Office child rule and Elastic's rule |
| **Any** process started by an Office app from `AppData`, `Users\Public`, `ProgramData`, `Windows\Tasks` or `Windows\Temp` now counts, even if it is not on the LOLBin list | SigmaHQ Office child rule |
| New rule: a LOLBin running **outside** `System32`, `SysWOW64`, `WinSxS` or `Microsoft.NET` (a copied binary under its real name) | Splunk ESCU has "Windows LOLBAS Executed Outside Expected Path" |
| New rule: renamed Office binary (via `OriginalFileName`) | SigmaHQ "Renamed Office Binary Execution" |
| Network connection stays a **score bonus**, not a standalone alert | Splunk deprecated "LOLBAS With Network Traffic" for high false positives and replaced it with rare-connection and uncommon-port variants |
| Internet zone scoring: zone 3 or 4 = +20, zone 2 (Trusted sites) = +10 | Microsoft documents that only zone 3 (Internet) files get macros blocked by default, and Trusted-site files do not |

## The detection

```
index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=1 OR (EventCode=3 Initiated=true) OR EventCode=22 OR (EventCode=11 TargetFilename IN ("*.exe","*.dll","*.scr","*.ps1","*.bat","*.cmd","*.vbs","*.vbe","*.js","*.jse","*.hta","*.wsf","*.msi","*.lnk","*.sct","*.xsl","*.dat")))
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
    bin="msdt" AND match(cmd,"it_browseforfile=|ms-msdt:|pcwdiagnostic"), "70|T1218|msdt exploitation arguments (Follina style)",
    match(bin,"^(forfiles|pcalua)$") AND match(cmd,"[-/][ac]\b"), "40|T1202|indirect command execution",
    match(bin,"^(expand|extrac32|makecab|esentutl|replace)$") AND match(cmd,"https?://|\\\\\\\\[^\\\\]+\\\\|:[^\\\\ ]+\.(exe|dll|ps1)|/vss"), "40|T1105;T1564.004;T1003.003|file copy, ADS or VSS LOLBin",
    bin="ftp" AND match(cmd,"[-/]s:"), "40|T1105|ftp script download",
    bin="curl" AND match(cmd,"https?://") AND match(cmd,"-o\b|--output|-O\b|--remote-name|-T\b|--upload-file"), "30|T1105|curl download or upload",
    match(bin,"^(powershell|pwsh)$") AND match(cmd,"[-/](e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|invoke-expression|\biex\b|start-bitstransfer|amsiutils|[-/]w(indowstyle)?\s+h(idden)?"), "35|T1059.001|PowerShell download, encoded or hidden",
    bin="schtasks" AND match(cmd,"[-/]create") AND match(cmd,"\\\\(users|programdata|temp|appdata|downloads|public)\\\\|https?://"), "30|T1053.005|schtasks create pointing at user path or remote",
    bin="reg" AND match(cmd,"\bsave\b.*\b(sam|security|system)\b"), "70|T1003.002|reg save credential hives",
    bin="vssadmin" AND match(cmd,"delete\s+shadows"), "80|T1490|vssadmin shadow copy deletion",
    bin="ntdsutil" AND match(cmd,"\bifm\b|create\s+full"), "80|T1003.003|ntdsutil IFM dump",
    match(bin,"^(certutil|mshta|regsvr32|rundll32|bitsadmin|wmic|msiexec|cscript|wscript|cmstp|installutil|regasm|regsvcs|odbcconf|hh|forfiles|pcalua|esentutl|expand|extrac32|makecab|ieexec|mavinject|ftp|msdt|msxsl)$") AND NOT match(img,"^[a-z]:\\\\windows\\\\(system32|syswow64|sysnative|winsxs|microsoft\.net)\\\\"), "60|T1036.005|LOLBin running outside the expected Windows path",
    renamed=1 AND match(orig_name,"^(certutil|mshta|regsvr32|rundll32|bitsadmin|wmic|msiexec|cscript|wscript|msbuild|installutil|regasm|regsvcs|cmstp|powershell|pwsh)$"), "60|T1036.003|System binary running under another name",
    renamed=1 AND match(orig_name,"^(excel|msaccess|mspub|onenote|outlook|powerpnt|winword|visio)$"), "60|T1036.003|Renamed Office binary",
    match(parent_image,"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf)\.exe$") AND (match(bin,"^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msbuild|certutil|certoc|bitsadmin|wmic|msiexec|installutil|regasm|regsvcs|cmstp|forfiles|pcalua|odbcconf|mavinject|curl|hh|schtasks|bash|wsl|msdt|msxsl|appvlp|javaw|mftrace|microsoft\.workflow\.compiler|workfolders|verclsid|scriptrunner|ieexec|control|xwizard|atbroker|bginfo|cdb|csi|dnx|dsget)$") OR match(img,"\\\\(appdata|users\\\\public|programdata|windows\\\\tasks|windows\\\\temp|windows\\\\system32\\\\tasks)\\\\")), "40|T1204.002;T1059|Document app spawned a shell, LOLBin or user-path binary"
  )
| where isnotnull(hit)
| eval base=tonumber(mvindex(split(hit,"|"),0)), mitre=mvindex(split(hit,"|"),1), technique=mvindex(split(hit,"|"),2)
| eventstats dc(host) as host_count by bin cmd
| eval p0_pguid=ParentProcessGuid
| join type=left max=1 p0_pguid [ search index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d@d
    | where match(lower(Image),"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|explorer|cmd|powershell|pwsh|wscript|cscript|mshta|wmiprvse|wsmprovhost|chrome|msedge|firefox|brave|thunderbird|7zfm|winrar)\.exe$") OR match(lower(Image),"\\\\(appdata|temp|downloads|desktop|documents|programdata)\\\\|\\\\users\\\\public\\\\")
    | rename ProcessGuid AS p0_pguid, Image AS p1_img, CommandLine AS p1_cmd, ParentProcessGuid AS p1_pguid, User AS p1_user
    | fields p0_pguid p1_img p1_cmd p1_pguid p1_user ]
| join type=left max=1 p1_pguid [ search index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d@d
    | where match(lower(Image),"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|explorer|cmd|powershell|pwsh|wscript|cscript|mshta|wmiprvse|wsmprovhost|chrome|msedge|firefox|brave|thunderbird|7zfm|winrar)\.exe$") OR match(lower(Image),"\\\\(appdata|temp|downloads|desktop|documents|programdata)\\\\|\\\\users\\\\public\\\\")
    | rename ProcessGuid AS p1_pguid, Image AS p2_img, CommandLine AS p2_cmd, ParentProcessGuid AS p2_pguid, User AS p2_user
    | fields p1_pguid p2_img p2_cmd p2_pguid p2_user ]
| join type=left max=1 p2_pguid [ search index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d@d
    | where match(lower(Image),"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|explorer|cmd|powershell|pwsh|wscript|cscript|mshta|wmiprvse|wsmprovhost|chrome|msedge|firefox|brave|thunderbird|7zfm|winrar)\.exe$") OR match(lower(Image),"\\\\(appdata|temp|downloads|desktop|documents|programdata)\\\\|\\\\users\\\\public\\\\")
    | rename ProcessGuid AS p2_pguid, Image AS p3_img, CommandLine AS p3_cmd, ParentProcessGuid AS p3_pguid, User AS p3_user
    | fields p2_pguid p3_img p3_cmd p3_pguid p3_user ]
| join type=left max=1 p3_pguid [ search index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d@d
    | where match(lower(Image),"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf|explorer|cmd|powershell|pwsh|wscript|cscript|mshta|wmiprvse|wsmprovhost|chrome|msedge|firefox|brave|thunderbird|7zfm|winrar)\.exe$") OR match(lower(Image),"\\\\(appdata|temp|downloads|desktop|documents|programdata)\\\\|\\\\users\\\\public\\\\")
    | rename ProcessGuid AS p3_pguid, Image AS p4_img, CommandLine AS p4_cmd, ParentProcessGuid AS p4_pguid, User AS p4_user
    | fields p3_pguid p4_img p4_cmd p4_pguid p4_user ]
| eval l1=lower(p1_img), l2=lower(p2_img), l3=lower(p3_img), l4=lower(p4_img)
| eval opener_lvl=case(match(l1,"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf)\.exe$"),1, match(l2,"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf)\.exe$"),2, match(l3,"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf)\.exe$"),3, match(l4,"\\\\(winword|excel|excelcnv|powerpnt|onenote|onenotem|onenoteim|onenoteviewer|outlook|msaccess|mspub|visio|winproj|graph|eqnedt32|fltldr|wordpad|wordview|acrord32|acrobat|foxitpdfreader|foxitreader|sumatrapdf)\.exe$"),4, true(),0)
| eval opener_img=case(opener_lvl=1,p1_img, opener_lvl=2,p2_img, opener_lvl=3,p3_img, opener_lvl=4,p4_img)
| eval opener_cmd=case(opener_lvl=1,p1_cmd, opener_lvl=2,p2_cmd, opener_lvl=3,p3_cmd, opener_lvl=4,p4_cmd)
| eval opener_user=case(opener_lvl=1,p1_user, opener_lvl=2,p2_user, opener_lvl=3,p3_user, opener_lvl=4,p4_user)
| eval opener_launcher=case(opener_lvl=1,p2_img, opener_lvl=2,p3_img, opener_lvl=3,p4_img)
| eval search_blob=coalesce(opener_cmd,"")." ".coalesce(CommandLine,"")." ".coalesce(p1_cmd,"")
| rex field=search_blob max_match=1 "(?i)\"(?<doc_q>(?:[a-z]:\\\\|\\\\\\\\)[^\"]+?\.(?:docm?|dotm?|docx|xlsm?|xlsb|xlsx|xlam|xll|pptm?|pptx|ppam|ppsm|one|pdf|rtf|lnk|iso|img|vhdx?|chm|hta|jse?|vbs|vbe|wsf|wsh|zip|rar|7z|html?|msi|xsl|sct|inf|cpl))\""
| rex field=search_blob max_match=1 "(?i)(?<doc_u>(?:[a-z]:\\\\|\\\\\\\\)[^\s\"]+?\.(?:docm?|dotm?|docx|xlsm?|xlsb|xlsx|xlam|xll|pptm?|pptx|ppam|ppsm|one|pdf|rtf|lnk|iso|img|vhdx?|chm|hta|jse?|vbs|vbe|wsf|wsh|zip|rar|7z|html?|msi|xsl|sct|inf|cpl))(?=\s|\"|$)"
| eval doc=coalesce(doc_q,doc_u), doc_lc=lower(doc), doc_name=lower(replace(doc,"^.*\\\\",""))
| join type=left max=1 host doc_lc [ search index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=15 earliest=-30d@d
    | rex field=TargetFilename "^(?<dl_path>.+?):(?<stream>[^:\\\\]+)$"
    | where lower(stream)="zone.identifier"
    | rex field=Contents "(?i)ZoneId=(?<zone_id>\d)"
    | rex field=Contents "(?i)ReferrerUrl=(?<referrer_url>\S+)"
    | rex field=Contents "(?i)HostUrl=(?<host_url>\S+)"
    | eval doc_lc=lower(dl_path), dl_by=Image, dl_time=_time
    | stats max(dl_time) as dl_time latest(dl_by) as dl_by latest(zone_id) as zone_id latest(referrer_url) as referrer_url latest(host_url) as host_url by host doc_lc ]
| join type=left max=1 host doc_name [ search index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=15 earliest=-30d@d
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
| eval risk=risk+case(zone_id="3" OR zone_id="4",20, zone_id="2",10, true(),0)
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

## Reading the output

| Column | Meaning |
|--------|---------|
| `user` | Account that ran the document app. This is who clicked. |
| `chain` | Process tree, up to four ancestors |
| `how_opened` | Double-clicked in Explorer, opened from Outlook, or from a browser |
| `doc` | Document or script path from the command lines |
| `dl_match` | `exact path` is strong. `filename only` is a lead. |
| `dl_by`, `referrer_url`, `host_url`, `zone_id` | Who wrote the file, where it came from, and its zone (3 = Internet, 2 = Trusted sites, 4 = Restricted). For files extracted from an archive, `referrer_url` can be a local path instead of a web address. |
| `net_conns`, `files_dropped`, `dns_queries` | What the same process did next |
| `host_count` | Hosts that ran this exact command in the window |

## Scoring

Technique base (30 to 85), plus: document app is direct parent +40, document app higher up +30, zone 3 or 4 +20, zone 2 +10, renamed binary +25, URL or UNC path +10, user-writable path +10, long or obfuscated command +10, WMI/WinRM parent +15, ran within an hour of download +5, external connection +35, executable or script dropped +25, DNS lookup +5, seen on 2 or fewer hosts +10, seen on 50 or more hosts -10.

Alert at 60 or higher: 60 to 79 medium, 80 to 99 high, 100 and up critical.

## Tuning

Add this right after `| where isnotnull(hit)` to exclude a known tool. This is an example only, so check the real parent path in your environment first:

```
| where NOT (bin="msiexec" AND match(parent_image,"\\\\ccmexec\.exe$"))
```

Exclude on binary plus parent path together, never on the binary alone. Run a week at threshold 40 first, then review the noisiest binary and parent pairs.

## Things this still cannot do

1. **Run fast on a big fleet.** Six `join` subsearches, each capped at 50,000 rows and about 60 seconds. Use short time ranges and a `host=` filter. The scalable design is a lookup- or datamodel-based version, which is how Splunk's own content is built (it uses `tstats` over the CIM Endpoint.Processes data model).
2. **See more than four parents.**
3. **See shortcut (`.lnk`) launches.** Sysmon does not say which shortcut started a process.
4. **Track container files reliably.** Red Canary documents ISO and similar container formats as the standard way around the Mark of the Web, so files opened from a mounted ISO can show no `zone_id`.
5. **See through spoofed parents, injection or hollowing.**
6. **Guarantee nothing is missed.** New LOLBins and arguments need rules added over time (the LOLBAS project is the reference list).
7. **Catch macro documents on internet-marked files by default.** Microsoft blocks VBA macros in Internet-zone (zone 3) files, so modern delivery often uses other formats. Files from Trusted sites (zone 2) are not blocked by default, which is why zone 2 gets a score.

## Test it

1. Run the "Run this first" search and confirm event codes appear.
2. On a lab machine: `copy %SystemRoot%\System32\certutil.exe %TEMP%\svc_helper.exe`, then run `%TEMP%\svc_helper.exe -urlcache -f http://<your-lab-server>/test.txt %TEMP%\test.txt`. You should see `renamed=1` and a score of at least 80.
3. Run `%TEMP%\svc_helper.exe` from a Word macro to test the chain. Because macros are blocked on internet-marked files by default, use `Unblock-File` on the test copy and check the download columns with a separate test.

## Sources I checked

1. Splunk ESCU on GitHub (`splunk/security_content`): `office_product_spawn_cmd_process.yml`, `lolbas_with_network_traffic.yml`, `detect_regasm_spawning_a_process.yml`, and the release notes listing the new LOLBAS rare-connection, uncommon-port, outside-expected-path and renamed-binary detections
2. research.splunk.com Sysmon EventID 1 data source page (source and sourcetype names)
3. SigmaHQ: `proc_creation_win_office_susp_child_processes.yml`, `proc_creation_win_renamed_office_processes.yml`
4. Elastic prebuilt rule: Suspicious MS Office Child Process
5. Red Canary: Mark-of-the-Web bypass (Sysmon Event 15 and Zone.Identifier contents)
6. Microsoft Learn: Macros from the internet are blocked by default in Office
7. Microsoft hunting tip on browser downloads (archive tools set `ReferrerUrl` to a local path)
