# Trend Vision One detection designs

These untested design files pair each Sigma UUID with an Endpoint Sensor event type, subtype and field predicates. For process creation, `processFilePath` is the proposed creator and `objectFilePath` and `objectCmd` identify the created process. For file creation, `processFilePath` identifies the writer and `objectFilePath` the target file. Registry-set telemetry separates `objectRegistryKeyHandle` and `objectRegistryValue`. Filter on both to approximate a Sigma TargetObject suffix.

Translate each design manually in Detection Model Management after validating event semantics and matching operators. The `predicates` block uses local Sigma-style operators, including regex and contains-all. Quarantined designs are provided for review and should stay disabled. Tenant testing and model assembly have not been performed.
