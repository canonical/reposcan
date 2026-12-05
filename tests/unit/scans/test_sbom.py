# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Tests for the SBOM scan (reposcan.scans.sbom) and CycloneDX merge."""

import json
from dataclasses import asdict
from typing import cast

from reposcan.execution.context import ExecutionContext
from reposcan.scans import cyclonedx
from reposcan.scans.cyclonedx import CycloneDxDocument
from reposcan.scans.model import ToolInvocationRecord
from reposcan.scans.sbom import SbomScan

# The SBOM scan ignores the context when building its invocations.
_NO_CTX = cast(ExecutionContext, None)


def _cyclonedx(
    components: list[dict],
    *,
    root: str | None = None,
    dependencies: dict[str, list[str]] | None = None,
) -> str:
    document: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": components,
    }
    if root is not None:
        document["metadata"] = {
            "component": {"bom-ref": root, "type": "application", "name": "/scan"}
        }
    if dependencies is not None:
        document["dependencies"] = [
            {"ref": ref, "dependsOn": depends_on}
            for ref, depends_on in dependencies.items()
        ]
    return json.dumps(document)


def _merge(*outputs: tuple[str, str]) -> CycloneDxDocument:
    documents = [cyclonedx.parse(text, scanner) for scanner, text in outputs]
    assert all(document is not None for document in documents)
    return cyclonedx.merge(cast(list[CycloneDxDocument], documents))


def _graph(document: CycloneDxDocument) -> dict[str, list[str]]:
    return {
        dependency["ref"]: dependency["dependsOn"]
        for dependency in document.to_dict().get("dependencies", [])
    }


def test_merge_dedups_by_purl_and_annotates_scanners() -> None:
    shared = {"type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.0.0"}
    trivy = _cyclonedx([shared, {"name": "a", "purl": "pkg:npm/a@1"}])
    syft = _cyclonedx([shared, {"name": "b", "purl": "pkg:npm/b@1"}])

    trivy_doc = cyclonedx.parse(trivy, "trivy")
    syft_doc = cyclonedx.parse(syft, "syft")
    assert trivy_doc is not None and syft_doc is not None
    result = cyclonedx.merge([trivy_doc, syft_doc])
    by_purl = {c["purl"]: c for c in result.components()}
    assert len(by_purl) == 3  # the shared component is deduped by purl
    scanners = [
        p["value"]
        for p in by_purl["pkg:npm/left-pad@1.0.0"]["properties"]
        if p["name"] == "reposcan:scanner"
    ]
    assert scanners == ["trivy", "syft"]


def test_merge_fills_fields_only_a_later_tool_reports() -> None:
    # trivy's record has no CPE, hashes, links or evidence; syft's does. The merged
    # component keeps trivy's values and gains everything only syft reported.
    trivy = _cyclonedx(
        [
            {
                "type": "library",
                "name": "lib",
                "version": "1.0",
                "purl": "pkg:pypi/lib@1.0",
                "properties": [{"name": "aquasecurity:trivy:PkgType", "value": "pip"}],
            }
        ]
    )
    syft_record = {
        "type": "library",
        "name": "lib",
        "version": "1.0",
        "purl": "pkg:pypi/lib@1.0",
        "cpe": "cpe:2.3:a:lib:lib:1.0:*:*:*:*:*:*:*",
        "hashes": [{"alg": "SHA-256", "content": "ab12"}],
        "externalReferences": [{"type": "website", "url": "https://lib.example"}],
        "evidence": {"occurrences": [{"location": "/scan/requirements.txt"}]},
        "properties": [{"name": "syft:package:foundBy", "value": "python-cataloger"}],
    }
    syft = _cyclonedx([syft_record])

    (component,) = _merge(("trivy", trivy), ("syft", syft)).components()

    for field_name in ("cpe", "hashes", "externalReferences", "evidence"):
        assert component[field_name] == syft_record[field_name]
    assert component["properties"] == [
        {"name": "aquasecurity:trivy:PkgType", "value": "pip"},
        {"name": "reposcan:scanner", "value": "trivy"},
        {"name": "syft:package:foundBy", "value": "python-cataloger"},
        {"name": "reposcan:scanner", "value": "syft"},
    ]


def test_merge_keeps_the_first_tools_value_when_tools_disagree() -> None:
    first = {
        "name": "lib",
        "purl": "pkg:npm/lib@1",
        "description": "from trivy",
        "hashes": [{"alg": "SHA-256", "content": "aaaa"}],
        "externalReferences": [{"type": "website", "url": "https://a.example"}],
        "evidence": {"occurrences": [{"location": "/scan/a/package.json"}]},
    }
    second = {
        "name": "lib",
        "purl": "pkg:npm/lib@1",
        "description": "from syft",
        "hashes": [
            {"alg": "SHA-256", "content": "bbbb"},
            {"alg": "SHA-1", "content": "cccc"},
        ],
        "externalReferences": [
            {"type": "website", "url": "https://a.example", "comment": "same link"},
            {"type": "vcs", "url": "https://git.example/lib"},
        ],
        "evidence": {"occurrences": [{"location": "/scan/b/package.json"}]},
    }

    (component,) = _merge(
        ("trivy", _cyclonedx([first])), ("syft", _cyclonedx([second]))
    ).components()

    assert component["description"] == "from trivy"
    # One digest per algorithm, and one entry per (type, url) link.
    assert component["hashes"] == [
        {"alg": "SHA-256", "content": "aaaa"},
        {"alg": "SHA-1", "content": "cccc"},
    ]
    assert component["externalReferences"] == [
        {"type": "website", "url": "https://a.example"},
        {"type": "vcs", "url": "https://git.example/lib"},
    ]
    assert component["evidence"]["occurrences"] == [
        {"location": "/scan/a/package.json"},
        {"location": "/scan/b/package.json"},
    ]


def test_merge_takes_licenses_from_one_tool_only() -> None:
    # A license expression can't be mixed with license objects, so the merged
    # component takes the licenses of the first tool that reports any.
    unlicensed = {"name": "a", "purl": "pkg:npm/a@1"}
    by_id = {"licenses": [{"license": {"id": "MIT"}}]}
    by_expression = {"licenses": [{"expression": "MIT OR Apache-2.0"}]}

    (component,) = _merge(
        ("trivy", _cyclonedx([unlicensed])),
        ("syft", _cyclonedx([unlicensed | by_id])),
        ("cdxgen", _cyclonedx([unlicensed | by_expression])),
    ).components()

    assert component["licenses"] == by_id["licenses"]


def test_merge_takes_the_package_name_from_the_first_tool_only() -> None:
    # cdxgen splits a Go module path into group and name; trivy doesn't. Taking
    # cdxgen's group next to trivy's name would read github.com/foo/github.com/...
    purl = "pkg:golang/github.com/foo/bar@v1.2.0"
    trivy = {"name": "github.com/foo/bar", "version": "v1.2.0", "purl": purl}
    cdxgen = {"group": "github.com/foo", "name": "bar", "version": "v1.2.0"}

    (component,) = _merge(
        ("trivy", _cyclonedx([trivy])),
        ("cdxgen", _cyclonedx([cdxgen | {"purl": purl}])),
    ).components()

    assert "group" not in component
    assert component["name"] == "github.com/foo/bar"


def test_merge_drops_the_bom_refs_inside_fields_a_later_tool_adds() -> None:
    # bom-refs must stay unique, and a later tool's refs mean nothing here.
    trivy = _cyclonedx(
        [
            {"bom-ref": "x", "name": "a", "purl": "pkg:npm/a@1"},
            {"bom-ref": "y", "name": "b", "purl": "pkg:npm/b@1"},
        ]
    )
    cdxgen = _cyclonedx(
        [
            {
                "bom-ref": "y",
                "name": "a",
                "purl": "pkg:npm/a@1",
                "supplier": {"bom-ref": "x", "name": "Acme"},
                "pedigree": {"ancestors": [{"bom-ref": "x", "name": "a-orig"}]},
                "evidence": {"occurrences": [{"bom-ref": "x", "location": "/a"}]},
            }
        ]
    )

    result = _merge(("trivy", trivy), ("cdxgen", cdxgen))

    refs = []

    def collect(value: object) -> None:
        if isinstance(value, dict):
            if "bom-ref" in value:
                refs.append(value["bom-ref"])
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)

    collect(result.to_dict())
    assert sorted(refs) == ["x", "y"]
    component = next(c for c in result.components() if c["name"] == "a")
    assert component["supplier"] == {"name": "Acme"}
    assert component["pedigree"] == {"ancestors": [{"name": "a-orig"}]}
    assert component["evidence"] == {"occurrences": [{"location": "/a"}]}


def test_merge_takes_supplier_and_identity_whole_from_one_tool() -> None:
    first = {
        "name": "a",
        "purl": "pkg:npm/a@1",
        "supplier": {"name": "Acme"},
        "evidence": {"identity": {"field": "purl", "confidence": 1}},
    }
    second = {
        "name": "a",
        "purl": "pkg:npm/a@1",
        "supplier": {"name": "Other", "url": ["https://other.example"]},
        "evidence": {
            "identity": {
                "field": "name",
                "confidence": 0.3,
                "methods": [{"technique": "filename", "confidence": 0.3}],
            }
        },
    }

    (component,) = _merge(
        ("trivy", _cyclonedx([first])), ("syft", _cyclonedx([second]))
    ).components()

    assert component["supplier"] == first["supplier"]
    assert component["evidence"] == first["evidence"]


def test_merge_treats_empty_values_as_missing() -> None:
    first = {"name": "a", "purl": "pkg:npm/a@1", "licenses": [], "description": ""}
    second = {
        "name": "a",
        "purl": "pkg:npm/a@1",
        "licenses": [{"license": {"id": "MIT"}}],
        "description": "A package",
    }

    (component,) = _merge(
        ("trivy", _cyclonedx([first])), ("syft", _cyclonedx([second]))
    ).components()

    assert component["licenses"] == second["licenses"]
    assert component["description"] == "A package"


def test_merge_without_dependencies_adds_no_graph() -> None:
    result = _merge(("trivy", _cyclonedx([{"name": "a", "purl": "pkg:npm/a@1"}])))
    assert "dependencies" not in result.to_dict()
    assert "metadata" not in result.to_dict()


def test_merge_unions_dependency_graphs_onto_merged_refs() -> None:
    # Each tool names the same packages with its own bom-refs. The merged graph must
    # use the refs of the merged components, keep the root's direct edges, and union
    # the edges both tools reported.
    trivy = _cyclonedx(
        [
            {"bom-ref": "pkg:npm/app@1", "name": "app", "purl": "pkg:npm/app@1"},
            {"bom-ref": "t-lib", "name": "lib", "purl": "pkg:npm/lib@1"},
        ],
        root="trivy-root",
        dependencies={"trivy-root": ["pkg:npm/app@1"], "pkg:npm/app@1": ["t-lib"]},
    )
    syft = _cyclonedx(
        [
            {"bom-ref": "s-app", "name": "app", "purl": "pkg:npm/app@1"},
            {"bom-ref": "s-util", "name": "util", "purl": "pkg:npm/util@1"},
        ],
        root="syft-root",
        dependencies={"syft-root": ["s-app"], "s-app": ["s-util"]},
    )

    result = _merge(("trivy", trivy), ("syft", syft))

    refs = {c["purl"]: c["bom-ref"] for c in result.components()}
    assert result.to_dict()["metadata"]["component"]["bom-ref"] == "trivy-root"
    assert _graph(result) == {
        "trivy-root": [refs["pkg:npm/app@1"]],
        refs["pkg:npm/app@1"]: [refs["pkg:npm/lib@1"], refs["pkg:npm/util@1"]],
    }


def test_merge_keeps_bom_refs_unique_across_tools() -> None:
    # Two tools reuse the same bom-ref for different packages; each edge must still
    # point at the package its own tool meant.
    trivy = _cyclonedx(
        [
            {"bom-ref": "1", "name": "a", "purl": "pkg:npm/a@1"},
            {"bom-ref": "2", "name": "b", "purl": "pkg:npm/b@1"},
        ],
        dependencies={"1": ["2"]},
    )
    syft = _cyclonedx(
        [
            {"bom-ref": "1", "name": "c", "purl": "pkg:npm/c@1"},
            {"bom-ref": "2", "name": "d", "purl": "pkg:npm/d@1"},
        ],
        dependencies={"1": ["2"]},
    )

    result = _merge(("trivy", trivy), ("syft", syft))

    refs = {c["purl"]: c["bom-ref"] for c in result.components()}
    assert len(set(refs.values())) == 4
    assert _graph(result) == {
        refs["pkg:npm/a@1"]: [refs["pkg:npm/b@1"]],
        refs["pkg:npm/c@1"]: [refs["pkg:npm/d@1"]],
    }


def test_merge_keeps_nested_component_refs_unique_and_reachable() -> None:
    # bom-refs must be unique across the document, nested components included, and
    # an edge may point at a nested component.
    trivy = _cyclonedx(
        [{"bom-ref": "x", "name": "x", "purl": "pkg:npm/x@1"}],
        dependencies={"x": []},
    )
    cdxgen = _cyclonedx(
        [
            {
                "bom-ref": "parent",
                "name": "parent",
                "purl": "pkg:npm/parent@1",
                "components": [{"bom-ref": "x", "name": "inner"}],
            }
        ],
        dependencies={"parent": ["x"]},
    )

    result = _merge(("trivy", trivy), ("cdxgen", cdxgen))

    top = {c["name"]: c for c in result.components()}
    inner_ref = top["parent"]["components"][0]["bom-ref"]
    assert inner_ref != top["x"]["bom-ref"]
    assert _graph(result) == {
        top["x"]["bom-ref"]: [],
        top["parent"]["bom-ref"]: [inner_ref],
    }


def test_merge_root_ref_does_not_collide_with_another_tools_component_ref() -> None:
    trivy = _cyclonedx(
        [{"bom-ref": "pkg:npm/a@1", "name": "a", "purl": "pkg:npm/a@1"}],
        root="r",
        dependencies={"r": ["pkg:npm/a@1"]},
    )
    syft = _cyclonedx(
        [
            {"bom-ref": "s-a", "name": "a", "purl": "pkg:npm/a@1"},
            {"bom-ref": "r", "name": "b", "purl": "pkg:npm/b@1"},
        ],
        dependencies={"s-a": ["r"]},
    )

    result = _merge(("trivy", trivy), ("syft", syft))

    refs = {c["name"]: c["bom-ref"] for c in result.components()}
    assert result.to_dict()["metadata"]["component"]["bom-ref"] == "r"
    assert refs["b"] != "r"
    assert _graph(result) == {"r": [refs["a"]], refs["a"]: [refs["b"]]}


def test_merge_unions_edges_of_a_package_one_tool_lists_twice() -> None:
    # A tool can list the same purl twice under different refs; both refs map to the
    # one merged component, and a ref only a later duplicate carries is still used.
    output = _cyclonedx(
        [
            {"name": "a", "purl": "pkg:npm/a@1"},
            {"bom-ref": "a2", "name": "a", "purl": "pkg:npm/a@1"},
            {"bom-ref": "a3", "name": "a", "purl": "pkg:npm/a@1"},
            {"bom-ref": "b", "name": "b", "purl": "pkg:npm/b@1"},
            {"bom-ref": "c", "name": "c", "purl": "pkg:npm/c@1"},
        ],
        dependencies={"a2": ["b"], "a3": ["c"]},
    )

    result = _merge(("syft", output))

    refs = {c["name"]: c["bom-ref"] for c in result.components()}
    assert refs["a"] == "a2"
    assert _graph(result) == {"a2": ["b", "c"]}


def test_merge_drops_edges_to_unknown_components() -> None:
    # An edge to a component the document does not list (e.g. the "." root that parse
    # drops) is dropped rather than left dangling. An explicit empty dependsOn ("no
    # dependencies") is kept, but dropped edges are not turned into that claim.
    output = _cyclonedx(
        [
            {"bom-ref": "a", "name": "a", "purl": "pkg:npm/a@1"},
            {"bom-ref": "b", "name": "b", "purl": "pkg:npm/b@1"},
            {"bom-ref": "dot", "type": "file", "name": "."},
        ],
        dependencies={"a": ["missing"], "b": [], "dot": ["a"]},
    )

    result = _merge(("syft", output))

    assert _graph(result) == {"b": []}


def test_include_dev_dependencies_steers_each_tool() -> None:
    by_tool = {
        i.tool: i
        for i in SbomScan(include_dev_dependencies=True).invocations(_NO_CTX, "/x")
    }
    assert "--include-dev-deps" in by_tool["trivy"].args  # trivy: CLI flag
    syft_env = by_tool["syft"].env or {}
    assert (
        syft_env.get("SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES") == "true"
    )  # syft: env
    assert "--required-only" not in by_tool["cdxgen"].args  # cdxgen: keep its default


def test_dev_dependencies_are_excluded_by_default() -> None:
    by_tool = {i.tool: i for i in SbomScan().invocations(_NO_CTX, "/x")}
    assert "--include-dev-deps" not in by_tool["trivy"].args
    assert "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES" not in (by_tool["syft"].env or {})
    assert "--required-only" in by_tool["cdxgen"].args  # cdxgen otherwise includes dev


def test_parse_drops_the_scanned_root_component() -> None:
    # Directory scans list a component named "." (or "./") for the scanned root; it is
    # the source, not a dependency, so parse drops it while keeping real packages.
    output = _cyclonedx(
        [
            {"type": "file", "name": "."},
            {"type": "library", "name": "flask", "purl": "pkg:pypi/flask@3.0.0"},
        ]
    )
    result = cyclonedx.parse(output, "syft")
    assert result is not None
    assert [c["name"] for c in result.components()] == ["flask"]


def test_parse_returns_none_on_non_cyclonedx_output() -> None:
    assert cyclonedx.parse("not cyclonedx", "syft") is None


def test_record_invocations_adds_a_formulation_workflow_with_command_and_env() -> None:
    doc = CycloneDxDocument(
        {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}
    )
    doc.record_invocations(
        [
            ToolInvocationRecord(
                tool="syft",
                args=[
                    "dir:/scan/acme",
                    "-o",
                    "cyclonedx-json",
                ],
                version="1.46.0",
                command=(
                    "/opt/reposcan/bin/syft",
                    "dir:/scan/acme",
                    "-o",
                    "cyclonedx-json",
                ),
                working_directory="/scan/acme",
                environment={"SYFT_CHECK_FOR_APP_UPDATE": "false"},
                exit_code=0,
                successful=True,
            )
        ]
    )
    (formula,) = doc.to_dict()["formulation"]
    (workflow,) = formula["workflows"]
    assert workflow["taskTypes"] == ["scan"]  # a valid CycloneDX task type
    executed = workflow["steps"][0]["commands"][0]["executed"]
    assert executed == "/opt/reposcan/bin/syft dir:/scan/acme -o cyclonedx-json"
    env_vars = workflow["inputs"][0]["environmentVars"]
    assert {"name": "SYFT_CHECK_FOR_APP_UPDATE", "value": "false"} in env_vars


def test_recorded_invocations_survive_a_json_round_trip_as_records() -> None:
    # Every field set, so the round trip is checked against the whole record rather
    # than against whichever fields happen not to be at their defaults.
    inv = ToolInvocationRecord(
        tool="govulncheck",
        args=["-format", "sarif", "./..."],
        ok_codes=(0, 3),
        cwd="/scan/x/sub",
        env={"GOFLAGS": "-mod=mod"},
        output_file="govulncheck.json",
        optional=True,
        version="1.1.4",
        command=("/opt/govulncheck", "-format", "sarif", "./...", "--exclude", "v"),
        working_directory="/scan/x/sub",
        environment={"GOFLAGS": "-mod=mod"},
        exit_code=3,
        successful=True,
    )
    doc = CycloneDxDocument({"bomFormat": "CycloneDX", "components": []})
    doc.record_invocations([inv])
    rendered = doc.to_dict()

    # As for SARIF: parsing gives records back, so a document that was read behaves
    # like one that was just produced.
    reread = CycloneDxDocument(json.loads(json.dumps(rendered)))
    (restored,) = reread.tool_invocations
    # Field by field, so a mismatch names the field rather than the whole record.
    assert asdict(restored) == asdict(inv)
    assert reread.to_dict() == rendered  # and rendering again changes nothing


def test_formulation_another_producer_wrote_is_left_alone() -> None:
    theirs = {"bom-ref": "their-build", "workflows": [{"uid": "build-0"}]}
    doc = CycloneDxDocument(
        {"bomFormat": "CycloneDX", "components": [], "formulation": [theirs]}
    )
    # Not under reposcan's bom-ref, so not read as records and not overwritten by the
    # entry reposcan appends.
    assert doc.tool_invocations == []
    doc.record_invocations([ToolInvocationRecord(tool="syft", args=[], version="1.0")])
    refs = [entry["bom-ref"] for entry in doc.to_dict()["formulation"]]
    assert refs == ["their-build", "reposcan-scan"]
