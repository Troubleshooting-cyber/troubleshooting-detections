# Troubleshooting Detections

- [Sigma detection index](sigma-detection-rules/README.md) and [Trend Vision One index](trend-vision-one-detections/README.md) include [CVE-2026-105519](trend-vision-one-detections/iis-cve-2026-105519/README.md) and [IIS2Bleed (CVE-2026-145705)](trend-vision-one-detections/iis2bleed-cve-2026-145705/README.md).

[IIS rule audit and model settings](IIS-AUDIT.md)

## NemesIIS

NemesIIS (CVE-2026-142748) is an IIS/ASP.NET vulnerability. This pack covers selected endpoint behaviors and artifacts from incident reports. An alert is a lead for correlation with IIS logs and host investigation. These rules do not identify HTTP exploitation attempts or establish causality.

- [Sigma detection rules](sigma-detection-rules/nemesiis-cve-2026-142748) contain eighteen experimental rules, including two focused follow-up hunts.
- [Trend Vision One index](trend-vision-one-detections/nemesiis-cve-2026-142748/README.md) links each Sigma rule to a pasteable query and a native `tm-v1` custom filter. The revised filters await validation in a Vision One tenant.
- [TrendAI commercial Endpoint Sensor schema](https://trendmicro.github.io/tm-v1-schema/pages/Endpoint/Endpoint%20Sensor) and [event mapping](https://docs.trendmicro.com/ja-jp/documentation/article/trend-vision-one-eventid-eventsubid-mapping) document fields and event types. Parent-to-subject mapping assumes the creator populates subject fields in process creation records. Validate this relationship, available fields, modifier support, path representation and case handling before deployment.
- [Microsoft advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) and [N-able incident observations](https://www.n-able.com/blog/nemesiis-what-were-seeing-in-the-wild-what-we-did-and-are-doing-about-it) establish the CVE context and source attribution.

## Coverage and limitations

| Rule | Evidence status | Scope |
| --- | --- | --- |
| [IIS Command Shell Discovery With Temporary Output](sigma-detection-rules/nemesiis-cve-2026-142748/iis-cmd-discovery-with-output.yml) | Experimental | Discovery arguments with the reported temporary-output pattern. |
| [IIS Child References Configuration and Connection Strings](sigma-detection-rules/nemesiis-cve-2026-142748/iis-config-secret-search.yml) | Experimental | Configuration and connection string references in one IIS child command line. |
| [nemesiis-command-line-markers](sigma-detection-rules/nemesiis-cve-2026-142748/nemesiis-command-line-markers.yml) | Experimental | N-able observed three tool markers; security testing may also match. |
| [iis-worker-launches-cmd](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-launches-cmd.yml) | Experimental | Direct IIS-to-cmd relationship reported by N-able; normal application execution is possible. |
| [iis-worker-launches-powershell](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-launches-powershell.yml) | Experimental | Direct IIS-to-Windows PowerShell is reported; PowerShell 7 is a behavior-based extension. |
| [iis-worker-launches-discovery-tools](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-launches-discovery-tools.yml) | Limited evidence | N-able reports discovery through cmd.exe. Direct worker ancestry and the full utility list are unverified campaign coverage. |
| [iis-worker-launches-file-transfer-tools](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-launches-file-transfer-tools.yml) | Limited evidence | N-able reports certutil later in an incident. The full utility list and direct IIS parent are unverified campaign coverage. |
| [iis-worker-redirects-command-output](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-redirects-command-output.yml) | Experimental | Reported temporary output supports the heuristic. Three separate substrings can match unrelated tokens. |
| [aspnet-machine-key-search](sigma-detection-rules/nemesiis-cve-2026-142748/aspnet-machine-key-search.yml) | Experimental | Machine key discovery is reported; command-line strings can reflect authorized maintenance and do not show key acquisition. |
| [nemesiis-pattern-temp-output-file-created](sigma-detection-rules/nemesiis-cve-2026-142748/nemesiis-pattern-temp-output-file-created.yml) | Limited evidence | Bitdefender reports six characters after the Windows Temp prefix. The exact character class and alternate profile path remain unverified. |
| [iis-worker-creates-aspnet-script-file](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-creates-aspnet-script-file.yml) | Limited evidence | Extension and writer are heuristic. The original draft has no web-root or file-content constraint and does not establish a web shell. |
| [winhealthmonitor-run-key-value-set](sigma-detection-rules/nemesiis-cve-2026-142748/winhealthmonitor-run-key-value-set.yml) | Experimental | N-able reported this Run value in an incident. The suffix can include additional hives, and the value name alone does not establish compromise. |
| [iis-worker-launches-suspicious-exe-with-vision-one-tags](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-launches-suspicious-exe-with-vision-one-tags.yml) | Experimental · vendor enrichment | Requires an IIS worker parent, a selected executable or staging path, and all three tags on the same record. The vendor tag association and native wildcard behavior await tenant verification. |
| [IIS Worker Launches SQL Server PowerShell](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-launches-sqlps.yml) | Experimental | Direct IIS execution of the SQL PowerShell host was reported during NemesIIS activity. The same loader also appeared on SQL servers outside this campaign. |
| [Service Host Lookalike Executed From Windows Temp](sigma-detection-rules/nemesiis-cve-2026-142748/windows-temp-service-host-execution.yml) | Experimental | Execution from the reported staging path indicates possible masquerading. This host-wide rule can also match unrelated malware and misses files that were only downloaded. |
| [PowerShell With Reported Encoded Stager Switch Sequence](sigma-detection-rules/nemesiis-cve-2026-142748/powershell-encoded-stager-switch-sequence.yml) | Experimental | Matches the ordered abbreviated switches reported in the mass campaign. Reordering switches or changing spacing can bypass the literal match. Inspect ancestry to establish IIS context. |
| [Sorry Ransomware Staging Project File Creation](sigma-detection-rules/nemesiis-cve-2026-142748/sorry-ransomware-staging-project-file-creation.yml) | Experimental | Matches the reported staging file. A hit does not establish initial access or encryption. |
| [IIS Worker Launches MSBuild](sigma-detection-rules/nemesiis-cve-2026-142748/iis-worker-launches-msbuild.yml) | Experimental | Direct parent-child behavior observed by Unit 42 on Exchange. Complements the staging-file rule; does not establish how access was obtained or whether files were encrypted. |

Direct-child rules miss descendants and alternate process names. Command-line rules depend on complete captured arguments. File and registry rules depend on sensor coverage and field population. IIS access logs, network events and script content are outside this pack's coverage.

## Authorship and license provenance

Jorge Espinosa García (Troubleshooting-cyber) directed the detection project, provided detection criteria, and reviewed the drafts. AI tools assisted with drafting, revision, and local validation. The per-rule references credit the researchers for their observations. No third-party detection files were imported. Similar generic conditions can predate these drafts. The original rules, queries, native filters, and documentation are distributed under the [MIT License](LICENSE). Referenced third-party materials retain their own terms. The [Sigma specification](https://github.com/SigmaHQ/sigma-specification) describes the format and does not assign a license to these drafts.
