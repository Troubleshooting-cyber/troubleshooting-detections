# Troubleshooting Detections

NemesIIS (CVE-2026-142748) is an IIS/ASP.NET vulnerability. This pack covers selected endpoint behaviors and artifacts from incident reports. An alert is a lead for correlation with IIS logs and host investigation. These rules do not identify HTTP exploitation attempts or establish causality.

- [Sigma detection rules](sigma-detection-rules/nemesiis-cve-2026-142748) contain seven experimental rules and four quarantined drafts.
- [Trend Vision One queries](trend-vision-one-detections/nemesiis-cve-2026-142748/README.md) provide one pasteable query per Sigma UUID. The queries are untested in a Vision One tenant.
- [TrendAI commercial Endpoint Sensor schema](https://trendmicro.github.io/tm-v1-schema/pages/Endpoint/Endpoint%20Sensor) and [event mapping](https://docs.trendmicro.com/ja-jp/documentation/article/trend-vision-one-eventid-eventsubid-mapping) document fields and event types. Parent-to-subject mapping assumes the creator populates subject fields in process creation records. Validate this relationship, available fields, modifier support, path representation and case handling before deployment.
- [Commercial API reference](https://automation.trendmicro.com/xdr/api-v3) redirected to a login page during review. This pack changes no API contract, calls no API, and makes no claim about commercial OpenAPI or in-tenant filter validation.
- [Microsoft advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) and [N-able incident observations](https://www.n-able.com/blog/nemesiis-what-were-seeing-in-the-wild-what-we-did-and-are-doing-about-it) establish the CVE context and source attribution.

## Coverage and limitations

| Draft | Disposition | Scope |
| --- | --- | --- |
| [command-line-markers](sigma-detection-rules/nemesiis-cve-2026-142748/command-line-markers.yml) | Experimental | N-able observed three tool markers; security testing may also match. |
| [iis-child-command-shell](sigma-detection-rules/nemesiis-cve-2026-142748/iis-child-command-shell.yml) | Experimental | Direct IIS-to-cmd relationship reported by N-able; normal application execution is possible. |
| [iis-child-powershell](sigma-detection-rules/nemesiis-cve-2026-142748/iis-child-powershell.yml) | Experimental | Direct IIS-to-Windows PowerShell is reported; PowerShell 7 is a behavior-based extension. |
| [iis-child-discovery](sigma-detection-rules/nemesiis-cve-2026-142748/quarantine/iis-child-discovery.yml) | Quarantined | N-able reports discovery through cmd.exe. Direct worker ancestry and the full utility list are unverified campaign coverage. |
| [iis-child-file-transfer](sigma-detection-rules/nemesiis-cve-2026-142748/quarantine/iis-child-file-transfer.yml) | Quarantined | N-able reports certutil later in an incident. The full utility list and direct IIS parent are unverified campaign coverage. |
| [temporary-output-redirection](sigma-detection-rules/nemesiis-cve-2026-142748/temporary-output-redirection.yml) | Experimental | Reported temporary output supports the heuristic. Three separate substrings can match unrelated tokens. |
| [aspnet-machine-key-discovery](sigma-detection-rules/nemesiis-cve-2026-142748/aspnet-machine-key-discovery.yml) | Experimental | Machine key discovery is reported; command-line strings can reflect authorized maintenance and do not show key acquisition. |
| [temporary-output-file](sigma-detection-rules/nemesiis-cve-2026-142748/quarantine/temporary-output-file.yml) | Quarantined | The Windows Temp prefix is reported. The alternate profile path and exact six-character shape remain unverified. |
| [iis-web-file-creation](sigma-detection-rules/nemesiis-cve-2026-142748/quarantine/iis-web-file-creation.yml) | Quarantined | Extension and writer are heuristic. The original draft has no web-root or file-content constraint and does not establish a web shell. |
| [winhealthmonitor-registry](sigma-detection-rules/nemesiis-cve-2026-142748/winhealthmonitor-registry.yml) | Experimental | N-able reported this Run value in an incident. The suffix can include additional hives, and the value name alone does not establish compromise. |

Direct-child rules miss descendants and alternate process names. Command-line rules depend on complete captured arguments. File and registry rules depend on sensor coverage and field population. IIS access logs, network events and script content are outside this pack's coverage.

## Authorship and license provenance

Jorge Espinosa García (Troubleshooting-cyber) directed the detection project, provided detection criteria, and reviewed the drafts. ChatGPT assisted with the original NemesIIS drafts, and OpenAI Codex assisted with drafting, revision, and local validation. The per-rule references credit the researchers for their observations. No third-party detection files were imported. Similar generic conditions can predate these drafts. No redistribution license has been selected for the pack. The [Sigma specification](https://github.com/SigmaHQ/sigma-specification) describes the format and does not assign a license to these drafts.

## Local verification

Install the dependencies in `requirements-test.txt`, then run `python -m pytest -q`. Tests use synthetic Windows records and check Sigma predicates and their corresponding Vision One query structure. They do not execute commands from events, contact endpoints, compile backend queries or enable filters.
