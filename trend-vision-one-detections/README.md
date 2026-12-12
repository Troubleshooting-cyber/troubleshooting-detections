# Trend Vision One queries

## Explorer validation

Use Events with endpoint telemetry for the 17 endpoint searches. Start with this positive control over a short interval on a known IIS server.

```text
eventSubId:2 AND processFilePath: "*\\w3wp.exe" AND objectFilePath: "*.exe"
```

Check the submitted query, active filters, time range and final status. Inspect processFilePath, objectFilePath, objectCmd and parentFilePath on the same row. The control checks the process mapping. High volumes are expected on some servers. Missing telemetry, failed searches and partial results must be investigated separately from completed searches with zero matches.

The 17 endpoint predicates completed in Explorer during a short live review. The control returned process records with the IIS worker in processFilePath and the child in objectFilePath. Individual detection positives still need testing. Explorer acceptance does not validate Custom Filter import or Workbench logic. The enriched tags rule remains on hold. Trend documents limitations for dotted custom tags and range comparisons in Custom Filters.

[Search syntax](https://docs.trendmicro.com/fr-fr/documentation/article/trend-vision-one-search-syntax) · [Custom filter limits](https://docs.trendmicro.com/fr-fr/documentation/article/trend-vision-one-custom-filter-query-format) · [Regex constraints](https://docs.trendmicro.com/fr-fr/documentation/article/trend-vision-one-using-regex-custom-filters)

## Packages

- [NemesIIS (CVE-2026-142748)](nemesiis-cve-2026-142748/README.md)
- [Microsoft IIS (CVE-2026-105519)](iis-cve-2026-105519/README.md)
- Requires IIS W3C data and verified mapping · [IIS2Bleed (CVE-2026-145705)](iis2bleed-cve-2026-145705/README.md)
