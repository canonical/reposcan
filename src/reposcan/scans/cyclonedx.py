# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Parse and merge CycloneDX SBOM documents.

An SBOM lists a repository's software components. SBOM tools each emit CycloneDX
JSON; these helpers merge several into one deduped inventory, annotating each
component with which scanners reported it (via CycloneDX `properties`).
"""

import copy
import json
import shlex
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

from reposcan.scans.model import ArtifactKind, ToolInvocationRecord
from reposcan.scans.repo import PROPERTY_SCHEMA, RepositoryState

# The property name carrying each contributing scanner on a merged component.
SCANNER_PROPERTY = "reposcan:scanner"

# The formulation entry reposcan writes, and the properties that make each workflow
# in it readable back as a record rather than parsed out of its display strings.
_FORMULATION_REF = "reposcan-scan"
_SCHEMA_PROPERTY = "reposcan:schema"
_REPOSITORY_PROPERTY = "reposcan:repository"
_ANALYSIS_PROPERTY = "reposcan:analysis"
_TOOL_PROPERTY = "reposcan:tool"
_VERSION_PROPERTY = "reposcan:version"
_COMMAND_PROPERTY = "reposcan:command"
_ARGS_PROPERTY = "reposcan:args"
_OK_CODES_PROPERTY = "reposcan:okCodes"
_OPTIONAL_PROPERTY = "reposcan:optional"
_CWD_PROPERTY = "reposcan:cwd"
_ENV_PROPERTY = "reposcan:env"
_OUTPUT_FILE_PROPERTY = "reposcan:outputFile"
_DIRECTORY_PROPERTY = "reposcan:workingDirectory"
_EXIT_CODE_PROPERTY = "reposcan:exitCode"
_SUCCESSFUL_PROPERTY = "reposcan:successful"


@dataclass(frozen=True)
class CycloneDxDocument:
    """A CycloneDX SBOM artifact (an Artifact of kind CYCLONEDX).

    Wraps the rendered CycloneDX `content` (a tool's output, or a `merge`).

    Invocations reposcan recorded are held as `ToolInvocationRecord`s rather than as
    a CycloneDX `formulation`, and `to_dict` renders them back. Constructing a
    document over content that already holds them reads them back out into records,
    so a document that was parsed behaves exactly like one that was just produced.
    Formulation reposcan did not write stays in the content untouched.
    """

    kind: ClassVar[ArtifactKind] = ArtifactKind.CYCLONEDX
    content: dict[str, Any]
    tool_invocations: list[ToolInvocationRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Read reposcan's own workflows out of the formulation and into records."""
        kept: list[dict[str, Any]] = []
        for entry in self.content.get("formulation", []):
            if entry.get("bom-ref") != _FORMULATION_REF:
                kept.append(entry)
                continue
            for workflow in entry.get("workflows", []):
                self.tool_invocations.append(_deserialize_invocation(workflow))
        if "formulation" in self.content:
            self.content["formulation"] = kept

    def to_dict(self) -> dict[str, Any]:
        """The SBOM as a CycloneDX document, with its invocations rendered in."""
        if not self.tool_invocations:
            return self.content
        workflows = [
            _serialize_invocation(index, inv)
            for index, inv in enumerate(self.tool_invocations)
        ]
        return {
            **self.content,
            "formulation": [
                *self.content.get("formulation", []),
                {"bom-ref": _FORMULATION_REF, "workflows": workflows},
            ],
        }

    def components(self) -> list[dict[str, Any]]:
        """Every component object the SBOM lists."""
        return self.content.get("components", [])

    def count(self) -> int:
        """The number of components the SBOM lists."""
        return len(self.components())

    def rows(self) -> tuple[list[str], list[list[str]]]:
        """A table of components: name, version, and type."""
        headers = ["COMPONENT", "VERSION", "TYPE"]
        rows = [
            [
                str(component.get("name", "")),
                str(component.get("version", "")),
                str(component.get("type", "")),
            ]
            for component in self.components()
        ]
        return headers, rows

    def record_provenance(
        self,
        repository: RepositoryState,
        *,
        analysis_uuid: str,
        started_at: str,
        finished_at: str,
        reposcan_version: str,
    ) -> None:
        """Record analysis metadata.

        `metadata.timestamp` and `metadata.tools` are official CycloneDX fields.
        CycloneDX has no equivalent of SARIF's version control provenance, so repo
        data goes in `metadata.properties`, JSON-encoded.
        """
        metadata = self.content.setdefault("metadata", {})
        metadata["timestamp"] = started_at
        metadata["tools"] = [{"name": "reposcan", "version": reposcan_version}]
        properties = [
            property
            for property in metadata.get("properties", [])
            if not str(property.get("name", "")).startswith("reposcan:")
        ]
        properties.append({"name": _SCHEMA_PROPERTY, "value": str(PROPERTY_SCHEMA)})
        properties.append(
            {
                "name": _REPOSITORY_PROPERTY,
                "value": json.dumps(repository.to_properties()),
            }
        )
        properties.append(
            {
                "name": _ANALYSIS_PROPERTY,
                "value": json.dumps(
                    {
                        "uuid": analysis_uuid,
                        "startedAt": started_at,
                        "finishedAt": finished_at,
                    }
                ),
            }
        )
        metadata["properties"] = properties

    def record_invocations(self, invocations: list[ToolInvocationRecord]) -> None:
        """Record the tool commands that produced this SBOM, replacing any held."""
        self.tool_invocations.clear()
        self.tool_invocations.extend(invocations)


def parse(text: str, scanner: str | None = None) -> CycloneDxDocument | None:
    """The CycloneDX document in `text`, or None if `text` is not CycloneDX.

    Pass `scanner` to annotate every component with the reposcan:scanner property.

    Args:
        text: JSON text expected to be a CycloneDX document.
        scanner: The scanner that produced the SBOM, to annotate its components; None
            to read the document back unchanged.

    Returns:
        A CycloneDxDocument if `text` is a CycloneDX JSON object, else None.
    """
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        return None
    # syft always lists a component named "." (or "./") for the scanned
    # directory, which is the source, not a dependency.
    components = document.get("components")
    if isinstance(components, list):
        document["components"] = [
            component
            for component in components
            if str(component.get("name", "")) not in (".", "./")
        ]
    sbom = CycloneDxDocument(document)
    if scanner is not None:
        for component in sbom.components():
            _record_scanner(component, scanner)
    return sbom


def _component_key(component: dict[str, Any]) -> str:
    """A dedup key for a component: its package URL, else type/name/version."""
    purl = component.get("purl")
    if purl:
        return f"purl:{purl}"
    type_ = component.get("type", "")
    name = component.get("name", "")
    version = component.get("version", "")
    return f"nv:{type_}:{name}:{version}"


def _record_scanner(component: dict[str, Any], scanner: str) -> None:
    """Add `scanner` to the component's properties (no duplicates)."""
    properties = component.setdefault("properties", [])
    for existing in properties:
        if (
            existing.get("name") == SCANNER_PROPERTY
            and existing.get("value") == scanner
        ):
            return
    properties.append({"name": SCANNER_PROPERTY, "value": scanner})


def _serialize_invocation(index: int, inv: ToolInvocationRecord) -> dict[str, Any]:
    """One executed tool command, as a CycloneDX formulation workflow."""
    workflow: dict[str, Any] = {
        "bom-ref": f"reposcan-{inv.tool}-{index}",
        "uid": f"{inv.tool}-{index}",
        "name": f"{inv.tool} {inv.version}",
        "taskTypes": ["scan"],
        "steps": [
            {"name": inv.tool, "commands": [{"executed": shlex.join(inv.command)}]}
        ],
        "properties": [
            {"name": _TOOL_PROPERTY, "value": inv.tool},
            {"name": _VERSION_PROPERTY, "value": inv.version},
            # `commands[].executed` is a display string by spec, so the argv is
            # carried here instead; otherwise it could not be read back exactly.
            {"name": _COMMAND_PROPERTY, "value": json.dumps(list(inv.command))},
            # The argv the scan asked for, before reposcan appended any of its own.
            {"name": _ARGS_PROPERTY, "value": json.dumps(list(inv.args))},
            {"name": _OK_CODES_PROPERTY, "value": json.dumps(list(inv.ok_codes))},
            {"name": _OPTIONAL_PROPERTY, "value": str(inv.optional).lower()},
            # JSON so that "unset" stays distinct from "set to the empty string";
            # CycloneDX property values are strings by spec.
            {"name": _CWD_PROPERTY, "value": json.dumps(inv.cwd)},
            {
                "name": _ENV_PROPERTY,
                "value": json.dumps(None if inv.env is None else dict(inv.env)),
            },
            {"name": _OUTPUT_FILE_PROPERTY, "value": json.dumps(inv.output_file)},
            {"name": _DIRECTORY_PROPERTY, "value": inv.working_directory},
            {"name": _EXIT_CODE_PROPERTY, "value": str(inv.exit_code)},
            {"name": _SUCCESSFUL_PROPERTY, "value": str(inv.successful).lower()},
        ],
    }
    if inv.environment:
        workflow["inputs"] = [
            {
                "environmentVars": [
                    {"name": key, "value": value}
                    for key, value in inv.environment.items()
                ]
            }
        ]
    return workflow


def _deserialize_invocation(workflow: dict[str, Any]) -> ToolInvocationRecord:
    """The record `_serialize_invocation` wrote.

    Only called for workflows under reposcan's own formulation entry, so every
    property it reads is one reposcan wrote. Every field of the record is written and
    read back, so the pair is a true inverse: a document that is serialized and parsed
    again holds the records it started with.
    """
    properties = {
        str(prop.get("name", "")): str(prop.get("value", ""))
        for prop in workflow.get("properties", [])
    }
    return ToolInvocationRecord(
        tool=properties.get(_TOOL_PROPERTY, ""),
        args=json.loads(properties.get(_ARGS_PROPERTY, "[]")),
        ok_codes=tuple(json.loads(properties.get(_OK_CODES_PROPERTY, "[0]"))),
        optional=properties.get(_OPTIONAL_PROPERTY, "") == "true",
        cwd=json.loads(properties.get(_CWD_PROPERTY, "null")),
        env=json.loads(properties.get(_ENV_PROPERTY, "null")),
        output_file=json.loads(properties.get(_OUTPUT_FILE_PROPERTY, "null")),
        version=properties.get(_VERSION_PROPERTY, ""),
        command=tuple(json.loads(properties.get(_COMMAND_PROPERTY, "[]"))),
        working_directory=properties.get(_DIRECTORY_PROPERTY, ""),
        environment={
            str(var.get("name", "")): str(var.get("value", ""))
            for entry in workflow.get("inputs", [])
            for var in entry.get("environmentVars", [])
        },
        exit_code=int(properties.get(_EXIT_CODE_PROPERTY, "-1")),
        successful=properties.get(_SUCCESSFUL_PROPERTY, "") == "true",
    )


# Fields that identify the package. They are taken from the first tool only:
# tools split a name differently (cdxgen gives a Go module's path as group and
# name, trivy and syft as the name alone), so mixing them makes a wrong name.
_IDENTITY_FIELDS = frozenset({"bom-ref", "type", "name", "group", "version", "purl"})
# Objects that only make sense whole (one organization, one license choice, one
# identity claim, one pedigree), so they are taken from a single tool. CycloneDX
# also doesn't allow a license expression to be mixed with license objects.
_WHOLE_FIELDS = frozenset(
    {"licenses", "supplier", "manufacturer", "identity", "pedigree"}
)


def _is_empty(value: Any) -> bool:
    return value is None or value == "" or value == [] or value == {}


def _without_refs(value: Any) -> Any:
    """A deep copy of `value` with every nested bom-ref removed.

    bom-refs must be unique across the merged document, and a later tool's refs
    only mean something in its own document.
    """
    if isinstance(value, dict):
        return {k: _without_refs(v) for k, v in value.items() if k != "bom-ref"}
    if isinstance(value, list):
        return [_without_refs(item) for item in value]
    return value


def _list_item_key(field_name: str, item: Any) -> str:
    """What makes `item` a duplicate of another item in the `field_name` list."""
    if isinstance(item, dict):
        if field_name == "hashes":
            # One digest per algorithm: a different digest from a later tool
            # usually describes another artifact (an sdist, not the wheel).
            return f"alg:{item.get('alg')}"
        if field_name == "externalReferences":
            return json.dumps([item.get("type"), item.get("url")])
    return json.dumps(_without_refs(item), sort_keys=True)


def _fill_missing(into: dict[str, Any], other: dict[str, Any]) -> None:
    """Merge into `into` what `other` adds, recursing into objects.

    A field `into` lacks (or has empty) is copied from `other`. Lists are unioned
    without duplicates, and objects are merged the same way, except the fields in
    `_WHOLE_FIELDS`, which are only taken whole. Where both have a scalar value,
    the value already in `into` is kept.
    """
    for key, value in other.items():
        if key == "bom-ref" or _is_empty(value):
            continue
        current = into.get(key)
        if _is_empty(current):
            into[key] = _without_refs(value)
        elif key in _WHOLE_FIELDS:
            continue
        elif isinstance(current, dict) and isinstance(value, dict):
            _fill_missing(current, value)
        elif isinstance(current, list) and isinstance(value, list):
            seen = {_list_item_key(key, item) for item in current}
            for item in value:
                item_key = _list_item_key(key, item)
                if item_key not in seen:
                    seen.add(item_key)
                    current.append(_without_refs(item))


def _merge_component(into: dict[str, Any], other: dict[str, Any]) -> None:
    """Merge `other`, a later tool's record of the same package, into `into`.

    The package's identity (name, group, version) and its nested components come
    from the first tool only. Anything else a later tool adds is kept: a CPE,
    hashes, external references, evidence or properties (including its
    reposcan:scanner annotation) the first tool didn't report.
    """
    _fill_missing(
        into,
        {
            key: value
            for key, value in other.items()
            if key not in _IDENTITY_FIELDS and key != "components"
        },
    )


def _unique_ref(ref: str, used: set[str]) -> str:
    """`ref`, or `ref` with a numeric suffix if another component already uses it."""
    candidate = ref
    suffix = 1
    while candidate in used:
        candidate = f"{ref}-{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _adopt_nested_refs(
    component: dict[str, Any],
    index: int,
    used: set[str],
    merged_refs: dict[tuple[int, str], str],
) -> None:
    """Make the bom-refs of `component`'s nested components unique, and map them.

    bom-refs must be unique across the whole document, nested components included,
    and edges may point at a nested component.
    """
    for child in component.get("components", []):
        ref = child.get("bom-ref")
        if ref:
            child["bom-ref"] = _unique_ref(str(ref), used)
            merged_refs[(index, str(ref))] = child["bom-ref"]
        _adopt_nested_refs(child, index, used, merged_refs)


def merge(documents: Sequence[CycloneDxDocument]) -> CycloneDxDocument:
    """Consolidate one or more normalized CycloneDX SBOMs into one deduped SBOM.

    Components with the same package URL (or type/name/version) are deduped into
    one record. Its name, group and version come from the first tool. A later
    tool's other fields are merged in rather than dropped: missing fields are
    filled, lists are unioned, objects are merged recursively, and where both
    tools give a scalar the first tool's value is kept. Licenses, supplier,
    manufacturer, evidence identity and pedigree are taken whole from one tool.

    Each tool's dependency graph is carried over too. A tool's `bom-ref`s only mean
    something within its own document, so every edge is rewritten to the `bom-ref`
    of the merged component it now points to, and the edges of all tools are unioned.
    Every tool describes the same scanned repository, so the first document's
    `metadata.component` becomes the merged root, and the other tools' roots are
    rewritten to it. That keeps direct dependencies (edges from the root) distinct
    from transitive ones. Edges that point to no component in the merged SBOM (for
    example, into the nested components of a duplicate that was deduped away) are
    dropped.

    Args:
        documents: The normalized CycloneDX artifacts to combine.

    Returns:
        A single CycloneDxDocument (CycloneDX 1.5).
    """
    rendered = [document.to_dict() for document in documents]
    by_key: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    used_refs: set[str] = set()
    root: dict[str, Any] | None = None
    # (document index, the document's own bom-ref) -> the bom-ref in the merged SBOM.
    merged_refs: dict[tuple[int, str], str] = {}
    for index, source_document in enumerate(rendered):
        document_root = source_document.get("metadata", {}).get("component")
        if isinstance(document_root, dict) and document_root.get("bom-ref"):
            if root is None:
                root = copy.deepcopy(document_root)
                root["bom-ref"] = _unique_ref(str(root["bom-ref"]), used_refs)
            merged_refs[(index, str(document_root["bom-ref"]))] = root["bom-ref"]
        for component in source_document.get("components", []):
            key = _component_key(component)
            ref = component.get("bom-ref")
            if key in by_key:
                kept = by_key[key]
                _merge_component(kept, component)
            else:
                kept = copy.deepcopy(component)
                # Assigned below, unique across every tool's components.
                kept.pop("bom-ref", None)
                _adopt_nested_refs(kept, index, used_refs, merged_refs)
                by_key[key] = kept
                order.append(key)
            if ref:
                if "bom-ref" not in kept:
                    kept["bom-ref"] = _unique_ref(str(ref), used_refs)
                merged_refs[(index, str(ref))] = kept["bom-ref"]

    dependencies: dict[str, list[str]] = {}
    for index, source_document in enumerate(rendered):
        for dependency in source_document.get("dependencies", []):
            source = merged_refs.get((index, str(dependency.get("ref", ""))))
            if source is None:
                continue
            depends_on = dependency.get("dependsOn", [])
            resolved = [
                target
                for target in (merged_refs.get((index, str(ref))) for ref in depends_on)
                if target is not None and target != source
            ]
            # An empty dependsOn states the component has no dependencies; keep that,
            # but don't turn edges to unknown components into that claim.
            if resolved or not depends_on:
                targets = dependencies.setdefault(source, [])
                targets.extend(t for t in resolved if t not in targets)

    content: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [by_key[key] for key in order],
    }
    if root is not None:
        content["metadata"] = {"component": root}
    if dependencies:
        content["dependencies"] = [
            {"ref": ref, "dependsOn": depends_on}
            for ref, depends_on in dependencies.items()
        ]
    # Carry every input's recorded formulation (tool provenance) onto the merged SBOM.
    formulation = [
        entry
        for source_document in rendered
        for entry in source_document.get("formulation", [])
    ]
    if formulation:
        content["formulation"] = formulation
    return CycloneDxDocument(content)
