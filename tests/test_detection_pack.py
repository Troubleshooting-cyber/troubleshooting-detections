import re
from pathlib import Path
from uuid import UUID

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
RULES = sorted((ROOT / "sigma-detection-rules").rglob("*.yml"))
MODELS = ROOT / "trend-vision-one-detections"


def load_yaml(path: Path) -> dict:
    class UniqueKeysLoader(yaml.SafeLoader):
        def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
            mapping = super().construct_mapping(node, deep)
            assert len(mapping) == len(node.value), f"Duplicate YAML key in {path}"
            return mapping

    return yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeysLoader)


def matches(detection: dict, event: dict[str, str]) -> bool:
    def field_matches(expression: str, expected: str | list[str]) -> bool:
        field, *modifiers = expression.split("|")
        if field not in event:
            return False
        actual = event[field]
        operations = {
            "exact": lambda value: actual.casefold() == value.casefold(),
            "contains": lambda value: value.casefold() in actual.casefold(),
            "endswith": lambda value: actual.casefold().endswith(value.casefold()),
            "re": lambda value: re.search(value, actual) is not None,
        }
        operation = operations[modifiers[0] if modifiers else "exact"]
        values = expected if isinstance(expected, list) else [expected]
        aggregate = all if modifiers[1:] == ["all"] else any
        return aggregate(operation(value) for value in values)

    return all(
        all(field_matches(key, value) for key, value in detection[name].items())
        for name in detection["condition"].split(" and ")
    )


def test_inventory() -> None:
    assert len(RULES) == len(list(MODELS.rglob("*.yml"))) == 10
    assert len({UUID(load_yaml(rule)["id"]) for rule in RULES}) == 10
    assert sum(rule.parent.name == "quarantine" for rule in RULES) == 4


@pytest.mark.parametrize("path", RULES, ids=lambda path: path.stem)
def test_yaml_and_synthetic_semantics(path: Path) -> None:
    rule = load_yaml(path)
    relative = path.relative_to(ROOT / "sigma-detection-rules")
    model = load_yaml(MODELS / relative)
    assert model["sigma_id"] == rule["id"]
    assert model["status"] == (
        "quarantined_untested" if path.parent.name == "quarantine" else "untested"
    )
    assert rule["status"] == "experimental"
    assert rule["author"] and all(url.startswith("https://") for url in rule["references"])
    category = rule["logsource"]["category"]
    expected_events = {
        "process_creation": ("TELEMETRY_PROCESS", "TELEMETRY_PROCESS_CREATE"),
        "file_event": ("TELEMETRY_FILE", "TELEMETRY_FILE_CREATE"),
        "registry_set": ("TELEMETRY_REGISTRY", "TELEMETRY_REGISTRY_SET"),
    }
    assert (model["event_type"], model["event_subtype"]) == expected_events[category]
    parent = r"C:\test\w3wp.exe"
    shell = r"C:\test\cmd.exe"
    process_samples = {
        "command-line-markers": (shell, "echo NEMESIIS-END"),
        "iis-child-command-shell": (shell, ""),
        "iis-child-powershell": (r"C:\test\PowerShell.exe", ""),
        "iis-child-discovery": (r"C:\test\whoami.exe", ""),
        "iis-child-file-transfer": (r"C:\test\certutil.exe", ""),
        "temporary-output-redirection": (shell, r"echo test > C:\Temp\o_demo.txt"),
        "aspnet-machine-key-discovery": (shell, "echo machineKey"),
    }
    if category == "process_creation":
        image, command = process_samples[path.stem]
        sigma_event = {"ParentImage": parent, "Image": image, "CommandLine": command}
        trend_event = {"processFilePath": parent, "objectFilePath": image, "objectCmd": command}
    elif category == "file_event":
        target = (
            r"C:\Windows\Temp\o_abc123.txt"
            if path.stem == "temporary-output-file"
            else r"C:\test\sample.aspx"
        )
        sigma_event = {"Image": parent, "TargetFilename": target}
        trend_event = {"processFilePath": parent, "objectFilePath": target}
    else:
        key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        sigma_event = {"TargetObject": key + r"\WinHealthMonitor"}
        trend_event = {"objectRegistryKeyHandle": key, "objectRegistryValue": "WinHealthMonitor"}

    for detection, event in [(rule["detection"], sigma_event), (model["predicates"], trend_event)]:
        assert matches(detection, event)
        used_fields = {
            expression.split("|")[0]
            for name in detection["condition"].split(" and ")
            for expression in detection[name]
        }
        for field in used_fields:
            assert not matches(detection, {**event, field: "unrelated"})


def test_output_redirection_requires_each_token() -> None:
    rule = load_yaml(ROOT / "sigma-detection-rules" / "temporary-output-redirection.yml")
    model = load_yaml(MODELS / "temporary-output-redirection.yml")
    for detection, parent_field, command_field in [
        (rule["detection"], "ParentImage", "CommandLine"),
        (model["predicates"], "processFilePath", "objectCmd"),
    ]:
        command = r"echo test > C:\Temp\o_demo.txt"
        for token in (">", ".txt", r"\Temp\o_"):
            assert not matches(
                detection, {parent_field: r"C:\test\w3wp.exe", command_field: command.replace(token, "")}
            )
