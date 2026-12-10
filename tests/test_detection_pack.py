import fnmatch
import json
import re
from pathlib import Path
from uuid import UUID

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
SIGMA = ROOT / "sigma-detection-rules" / "nemesiis-cve-2026-142748"
RULES = sorted(SIGMA.rglob("*.yml"))
QUERIES = ROOT / "trend-vision-one-detections" / "nemesiis-cve-2026-142748"


def load_yaml(path: Path) -> dict:
    class UniqueKeysLoader(yaml.SafeLoader):
        def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
            mapping = super().construct_mapping(node, deep)
            assert len(mapping) == len(node.value), f"Duplicate YAML key in {path}"
            return mapping

    return yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeysLoader)


def matches(detection: dict, event: dict[str, str | list[str]]) -> bool:
    def field_matches(expression: str, expected: str | int | list[str]) -> bool:
        field, *modifiers = expression.split("|")
        if field not in event:
            return False
        actual = event[field]
        actual_values = actual if isinstance(actual, list) else [actual]
        operations = {
            "exact": lambda value: any(item.casefold() == str(value).casefold() for item in actual_values),
            "contains": lambda value: value.casefold() in actual.casefold(),
            "endswith": lambda value: actual.casefold().endswith(value.casefold()),
            "re": lambda value: re.search(value, actual) is not None,
        }
        operator = next((modifier for modifier in modifiers if modifier != "all"), "exact")
        operation = operations[operator]
        values = expected if isinstance(expected, list) else [expected]
        aggregate = all if "all" in modifiers else any
        return aggregate(operation(value) for value in values)

    return all(
        all(field_matches(key, value) for key, value in detection[name].items())
        for name in detection["condition"].split(" and ")
    )



def query_matches(query: str, event: dict[str, str | list[str]]) -> bool:
    """Approximate this pack's query grammar locally, without the TrendAI engine."""
    for line in query.splitlines():
        if line.startswith("eventSubId:"):
            if "eventSubId" in event and line.split(":")[1].removesuffix(" AND") != event["eventSubId"]:
                return False
            continue
        clause = line.removesuffix(" AND").removeprefix("(").removesuffix(")")
        terms = re.split(r" (?:AND|OR) ", clause)
        results = []
        for term in terms:
            field, expression = term.split(": ", 1)
            actual = event.get(field, "")
            if expression.startswith("/"):
                results.append(re.search(expression[1:-1], actual) is not None)
            else:
                values = actual if isinstance(actual, list) else [actual]
                results.append(any(fnmatch.fnmatchcase(value.casefold(), json.loads(expression).casefold()) for value in values))
        if not (any(results) if " OR " in clause else all(results)):
            return False
    return True


def test_inventory() -> None:
    assert len(RULES) == len(list(QUERIES.rglob("*.txt"))) == 11
    assert len({UUID(load_yaml(rule)["id"]) for rule in RULES}) == 11
    assert all(rule.parent == SIGMA for rule in RULES)
    assert all(query.parent == QUERIES for query in QUERIES.rglob("*.txt"))
    assert {rule.stem for rule in RULES} == {
        native.stem for native in (QUERIES / "custom-filters").glob("*.yml")
    }


@pytest.mark.parametrize("index", [ROOT / "README.md", SIGMA.parent / "README.md", QUERIES / "README.md"])
def test_documentation_links_resolve(index: Path) -> None:
    for target in re.findall(r"\]\(([^)]+)\)", index.read_text(encoding="utf-8")):
        if not target.startswith("https://"):
            assert (index.parent / target).exists(), (index, target)


@pytest.mark.parametrize("path", RULES, ids=lambda path: path.stem)
def test_yaml_and_synthetic_semantics(path: Path) -> None:
    rule = load_yaml(path)
    relative = path.relative_to(SIGMA)
    query = (QUERIES / relative.with_suffix(".txt")).read_text(encoding="utf-8")
    index = (QUERIES / "README.md").read_text(encoding="utf-8")
    assert rule["id"] in index
    assert f"({relative.with_suffix('.txt').as_posix()})" in index
    assert f"../../{path.relative_to(ROOT).as_posix()})" in index
    query_path = (QUERIES / relative.with_suffix(".txt")).relative_to(ROOT).as_posix()
    assert any(url.endswith(f"/blob/main/{query_path}") for url in rule["references"])
    assert rule["status"] == "experimental"
    assert rule["author"] and all(url.startswith("https://") for url in rule["references"])
    if (rule["logsource"].get("product"), rule["logsource"].get("service")) == ("trendmicro", "visionone"):
        tags = ["XSAE.F2621", "MITRE.T1505.003", "MITRE.T1190"]
        sample = {
            "tags": tags,
            "eventSubId": "2",
            "processFilePath": r"C:\Windows\System32\inetsrv\w3wp.exe",
            "objectFilePath": r"C:\Windows\System32\cmd.exe",
        }
        positive = [
            sample,
            {**sample, "objectFilePath": r"C:\ProgramData\fixture.exe"},
        ]
        negative = [
            {**sample, "tags": tags[:index] + tags[index + 1:]} for index in range(len(tags))
        ]
        negative.extend([
            {**sample, "eventSubId": "101"},
            {**sample, "processFilePath": r"C:\Windows\System32\services.exe"},
            {**sample, "objectFilePath": r"C:\Program Files\App\worker.exe"},
            {**sample, "objectFilePath": r"C:\ProgramData\fixture.dll"},
        ])
        for expected, fixtures in [(True, positive), (False, negative)]:
            for fixture in fixtures:
                assert matches(rule["detection"], fixture) == expected
                assert query_matches(query, fixture) == expected
        return
    category = rule["logsource"]["category"]
    expected_events = {
        "process_creation": 2,
        "file_event": 101,
        "registry_set": 402,
    }
    assert query.startswith(f"eventSubId:{expected_events[category]} AND\n")
    parent = r"C:\test\w3wp.exe"
    shell = r"C:\test\cmd.exe"
    process_samples = {
        "nemesiis-command-line-markers": (shell, "echo NEMESIIS-END"),
        "iis-worker-launches-cmd": (shell, ""),
        "iis-worker-launches-powershell": (r"C:\test\PowerShell.exe", ""),
        "iis-worker-launches-discovery-tools": (r"C:\test\whoami.exe", ""),
        "iis-worker-launches-file-transfer-tools": (r"C:\test\certutil.exe", ""),
        "iis-worker-redirects-command-output": (shell, r"echo test > C:\Temp\o_demo.txt"),
        "aspnet-machine-key-search": (shell, "echo machineKey"),
    }
    if category == "process_creation":
        image, command = process_samples[path.stem]
        sigma_event = {"ParentImage": parent, "Image": image, "CommandLine": command}
        trend_event = {"processFilePath": parent, "objectFilePath": image, "objectCmd": command}
    elif category == "file_event":
        target = (
            r"C:\Windows\Temp\o_abc123.txt"
            if path.stem == "nemesiis-pattern-temp-output-file-created"
            else r"C:\test\sample.aspx"
        )
        sigma_event = {"Image": parent, "TargetFilename": target}
        trend_event = {"processFilePath": parent, "objectFilePath": target}
    else:
        key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        sigma_event = {"TargetObject": key + r"\WinHealthMonitor"}
        trend_event = {"objectRegistryKeyHandle": key, "objectRegistryValue": "WinHealthMonitor"}

    for detection, event in [(rule["detection"], sigma_event)]:
        assert matches(detection, event)
        used_fields = {
            expression.split("|")[0]
            for name in detection["condition"].split(" and ")
            for expression in detection[name]
        }
        for field in used_fields:
            assert not matches(detection, {**event, field: "unrelated"})

    assert query_matches(query, trend_event)
    for field in trend_event:
        if f"{field}:" in query:
            assert not query_matches(query, {**trend_event, field: "unrelated"})


def test_output_redirection_requires_each_token() -> None:
    rule = load_yaml(SIGMA / "iis-worker-redirects-command-output.yml")
    query = (QUERIES / "iis-worker-redirects-command-output.txt").read_text(encoding="utf-8")
    for detection, parent_field, command_field in [
        (rule["detection"], "ParentImage", "CommandLine"),
    ]:
        command = r"echo test > C:\Temp\o_demo.txt"
        for token in (">", ".txt", r"\Temp\o_"):
            assert not matches(
                detection, {parent_field: r"C:\test\w3wp.exe", command_field: command.replace(token, "")}
            )

    for token in (">", ".txt", r"\Temp\o_"):
        assert not query_matches(
            query, {"processFilePath": r"C:\test\w3wp.exe", "objectCmd": command.replace(token, "")}
        )

@pytest.mark.parametrize("query_path", sorted(QUERIES.glob("*.txt")), ids=lambda path: path.stem)
def test_native_filter_preserves_query_clauses(query_path: Path) -> None:
    native = query_path.parent / "custom-filters" / query_path.with_suffix(".yml").name
    header = native.read_text(encoding="utf-8").splitlines()[0]
    assert (native.parent / header.removeprefix("# Sigma source: ")).resolve() == (
        SIGMA / query_path.with_suffix(".yml").name
    ).resolve()
    model = load_yaml(native)
    assert model["taxonomy"] == "tm-v1"
    selectors = model["detection"].copy()
    condition = selectors.pop("condition")
    assert len(selectors) <= 19
    assert condition.split(" and ") == list(selectors)
    subtype = selectors.pop("event_scope")["eventSubId"]
    expected_families = {
        "TELEMETRY_PROCESS_CREATE": "TELEMETRY_PROCESS",
        "TELEMETRY_FILE_CREATE": "TELEMETRY_FILE",
        "TELEMETRY_REGISTRY_SET": "TELEMETRY_REGISTRY",
    }
    assert model["logsource"] == {
        "category": "ENDPOINT_ACTIVITY",
        "product": "windows",
        "definition": expected_families[subtype],
    }
    codes = {"TELEMETRY_PROCESS_CREATE": 2, "TELEMETRY_FILE_CREATE": 101, "TELEMETRY_REGISTRY_SET": 402}
    query_lines = query_path.read_text(encoding="utf-8").splitlines()
    assert query_lines[0] == f"eventSubId:{codes[subtype]} AND"

    translated = []
    for selector in selectors.values():
        ((field, value),) = selector.items()
        if field.endswith("|re"):
            translated.append(f"{field.removesuffix('|re')}: /{value}/")
            continue
        values = value if isinstance(value, list) else [value]
        terms = [
            f"{field}: {json.dumps(item.removeprefix('*').removesuffix('*') if field == 'tags' else item.replace(chr(92) * 2, chr(92)))}"
            for item in values
        ]
        translated.append(f"({' OR '.join(terms)})" if isinstance(value, list) else terms[0])
        if field == "tags":
            assert value.startswith("*") and value.endswith("*")
            assert model["title"].startswith("Review -")
    original = " AND ".join(line.removesuffix(" AND") for line in query_lines[1:])
    if query_path.stem == "iis-worker-redirects-command-output":
        original = original.replace("(", "").replace(")", "")
    assert " AND ".join(translated) == original
