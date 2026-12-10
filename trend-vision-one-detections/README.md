# Trend Vision One queries

Each .txt file contains a query for the Query box in Detection Model Management or for Endpoint Activity Data in XDR Data Explorer. These candidates have not been tested in a Vision One tenant. Select the corresponding event family in Detection Model Management.

Process creation uses processFilePath for the proposed creator and objectFilePath and objectCmd for the created process. File creation uses processFilePath for the writer and objectFilePath for the target. Registry set combines the key and value in separate fields. Wildcards approximate Sigma substring and suffix matching. Vision One tokenization, escaping, process ancestry, and case handling may differ from Sigma. Quarantined queries are for review only.

| Query | Sigma UUID | Event subtype | Coverage and limitations |
| --- | --- | --- | --- |
| [aspnet-machine-key-discovery.txt](aspnet-machine-key-discovery.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c007` | TELEMETRY_PROCESS_CREATE (2) | Machine key discovery is reported; command-line strings can reflect authorized maintenance and do not show key acquisition. |
| [command-line-markers.txt](command-line-markers.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c001` | TELEMETRY_PROCESS_CREATE (2) | N-able observed three tool markers; security testing may also match. |
| [iis-child-command-shell.txt](iis-child-command-shell.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c002` | TELEMETRY_PROCESS_CREATE (2) | Direct IIS-to-cmd relationship reported by N-able; normal application execution is possible. |
| [iis-child-powershell.txt](iis-child-powershell.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c003` | TELEMETRY_PROCESS_CREATE (2) | Direct IIS-to-Windows PowerShell is reported; PowerShell 7 is a behavior-based extension. |
| [temporary-output-redirection.txt](temporary-output-redirection.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c006` | TELEMETRY_PROCESS_CREATE (2) | Reported temporary output supports the heuristic. Three separate substrings can match unrelated tokens. |
| [winhealthmonitor-registry.txt](winhealthmonitor-registry.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c010` | TELEMETRY_REGISTRY_SET (402) | N-able reported this Run value in an incident. The suffix can include additional hives, and the value name alone does not establish compromise. |
| [iis-child-discovery.txt](quarantine/iis-child-discovery.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c004` | TELEMETRY_PROCESS_CREATE (2) | N-able reports discovery through cmd.exe. Direct worker ancestry and the full utility list are unverified campaign coverage. |
| [iis-child-file-transfer.txt](quarantine/iis-child-file-transfer.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c005` | TELEMETRY_PROCESS_CREATE (2) | N-able reports certutil later in an incident. The full utility list and direct IIS parent are unverified campaign coverage. |
| [iis-web-file-creation.txt](quarantine/iis-web-file-creation.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c009` | TELEMETRY_FILE_CREATE (101) | Extension and writer are heuristic. The original draft has no web-root or file-content constraint and does not establish a web shell. |
| [temporary-output-file.txt](quarantine/temporary-output-file.txt) | `873c2df1-95c4-48b0-a6c4-3c33a2e8c008` | TELEMETRY_FILE_CREATE (101) | The Windows Temp prefix is reported. The alternate profile path and exact six-character shape remain unverified. |

References

- [Commercial Endpoint Sensor schema](https://trendmicro.github.io/tm-v1-schema/pages/Endpoint/Endpoint%20Sensor)
- [Event ID and subtype mapping](https://docs.trendmicro.com/ja-jp/documentation/article/trend-vision-one-eventid-eventsubid-mapping)
- [Filter query format](https://docs.trendmicro.com/fr-fr/documentation/article/trend-vision-one-custom-filter-query-format)
- [Search syntax](https://docs.trendmicro.com/fr-fr/documentation/article/trend-vision-one-search-syntax)
- [Regular expressions in custom filters](https://docs.trendmicro.com/fr-fr/documentation/article/trend-vision-one-using-regex-custom-filters)
