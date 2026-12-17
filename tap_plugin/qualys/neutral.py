"""The neutral finding beside Qualys's own records (req-qualys-neutral, req-qualys-package-link).

A page that shows vulnerabilities from every scanner reads compliance_core's types, not each scanner's: a
component carries a finding, and the finding concerns a shared vulnerability record. Qualys's QID fans out to
CVEs, so the unit is the host and the CVE, as for Tenable: two QIDs naming one CVE on one host make one
neutral finding, detailed by both detections.

Pure: the detections, the CVE lists and what the grid holds come in; GRIFT fragments go out. No grid is read
here, so the rules can be tested without a database.
"""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from tap_plugin.computing_core.package_identity import distro_problem
from tap_plugin.qualys.models.detection import WITHDRAWAL_REASONS
from tap_plugin.qualys.parsers.package_table import package_version, without_arch

# LOAD-BEARING (req-qualys-neutral-8): the neutral finding's ``source``, and half of its natural key with
# ``source_key``. Changing it leaves every finding already on the grid under the old value and mints a second
# finding per host and CVE under the new one; a consumer filtering by scanner loses Qualys's. Change it only
# through a spec change and a breaking release that names it; test_qualys_neutral.py pins the literal.
SOURCE = "qualys"
FINDING_TYPE = "compliance_core__compliance_finding"
VULNERABILITY_TYPE = "compliance_core__compliance_vulnerability"
PACKAGE_TYPE = "computing_core__package"
CARRIES = "CARRIES_COMPLIANCE_FINDING__compliance_core"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
DETAILS = "DETAILS_COMPLIANCE_FINDING__qualys"
#: Where the finding was found: its host (compliance_core, owner ruling Q7a; req-qualys-found-on). A plain reference.
FOUND_ON = "FOUND_ON_COMPLIANCE_TARGET__compliance_core"
ABOUT_VULNERABILITY = "ABOUT_VULNERABILITY__qualys"
FOUND_IN_PACKAGE = "FOUND_IN_PACKAGE__qualys"
# LOAD-BEARING (req-qualys-neutral-7): other plugins key on this exact string. From 2026-11-29 vuln_mosaic
# keys its updates on it, telling the vulnerability-record scores Qualys wrote by matching cvss_source. Changing a
# character here (case, spacing, wording) silently breaks every consumer, and records already on the grid
# keep the old value. Change it only through a spec change and a breaking release that tells each consumer;
# test_qualys_neutral.py pins the literal so an edit here fails a test first.
CVSS_SOURCE = "Qualys knowledge base"

MAX_VULN_ID = 128
_MAX_NAME = 255
_MAX_SUMMARY = 500


def source_key(subscription_key: str, host_id: str, cve_id: str) -> str:
    """The SHA-256 of the compact JSON array ``[subscription_key, host_id, cve_id]``, never of a concatenation."""
    return hashlib.sha256(json.dumps([subscription_key, host_id, cve_id], separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def finding_key(subscription_key: str, host_id: str, cve_id: str) -> dict[str, str]:
    return {"source": SOURCE, "source_key": source_key(subscription_key, host_id, cve_id)}


def usable_vuln_id(vuln_id: Any) -> bool:
    return isinstance(vuln_id, str) and 0 < len(vuln_id) <= MAX_VULN_ID


def cve_ids(cve_list: Any) -> list[str]:
    """The CVE ids a QID's CVE list names, in order, once each; an entry with no id is skipped."""
    out: list[str] = []
    for entry in cve_list or []:
        cve = entry.get("id") if isinstance(entry, dict) else None
        if isinstance(cve, str) and cve and cve not in out:
            out.append(cve)
    return out


def cvss_of(vuln: dict[str, Any]) -> dict[str, Any]:
    """The QID's CVSS base score, v3 before v2, with its vector and version; nothing when it has none.

    A score that is not a number from 0 to 10 is no score.
    """
    for version, label in (("cvss_v3", "3"), ("cvss_v2", "2")):
        block = vuln.get(version)
        if not isinstance(block, dict):
            continue
        base = block.get("base")
        try:
            score = float(base) if isinstance(base, (str, int, float)) and not isinstance(base, bool) else -1.0
        except ValueError:
            continue
        if 0 <= score <= 10:
            out: dict[str, Any] = {"cvss_score": score, "cvss_version": label, "cvss_source": CVSS_SOURCE}
            vector = block.get("vector_string")
            if isinstance(vector, str) and vector:
                out["cvss_vector"] = vector
            return out
    return {}


#: computing_core's package key, in its order: ecosystem, distro, name, version (req-computing-core-package-9).
PackageKey = tuple[str, str, str, str]


def _package_limits() -> tuple[int | None, ...]:
    """The column widths of computing_core's package key, read from the installed model, not copied here."""
    from django.apps import apps

    model = apps.get_model("computing_core", "Package")
    return tuple(model._meta.get_field(name).max_length for name in ("ecosystem", "distro", "name", "version"))


def package_fits(parts: PackageKey) -> bool:
    """Whether a key's parts fit the package columns; one that does not is never sent, so it cannot fail a batch."""
    return all(limit is None or len(part) <= limit for part, limit in zip(parts, _package_limits(), strict=True))


def package_key(observation: dict[str, Any]) -> PackageKey | None:
    """The computing_core package an observation names, only where the parser was sure and the key fits (-1)."""
    if observation.get("mapping_unambiguous") is not True:
        return None
    ecosystem, distro, name = observation.get("ecosystem"), observation.get("distro"), observation.get("name")
    installed = observation.get("installed_version")
    # The raw installed version stays on the observation as evidence; the package is keyed by computing_core's
    # spelling of it, an RPM's architecture token removed (req-qualys-parsers-6).
    version = package_version(ecosystem, installed) if isinstance(ecosystem, str) and isinstance(installed, str) else None
    parts = (ecosystem, distro, name, version)
    if not all(isinstance(p, str) and p for p in parts) or distro_problem(ecosystem, distro) is not None:  # type: ignore[arg-type]
        return None
    return parts if package_fits(parts) else None  # type: ignore[return-value,arg-type]


def package_ref(key: PackageKey) -> dict[str, Any]:
    return {"entity_type": PACKAGE_TYPE, "key": {"ecosystem": key[0], "distro": key[1], "name": key[2], "version": key[3]}}


#: A detection's withdrawal reason in compliance_core's convention for the finding's ``withdrawal_reason``
#: (req-compliance-core-finding-status; req-qualys-states-13).
FINDING_WITHDRAWAL_REASON = dict(zip(WITHDRAWAL_REASONS, ("not_returned", "target_not_returned", "ignored_at_source", "target_retired_at_source",
                                                         "suspended_at_source"), strict=True))


@dataclass
class Detection:
    """What the neutral rules need of one detection, from this run or as the grid holds it."""

    qid: str
    unique_vuln_id: str
    state: str
    severity: str | None
    first_found_datetime: str | None
    package_observations: list[dict[str, Any]] | None
    ref: str | None = None  # the batch ref when this run wrote it; None for a held detection not read this run
    withdrawal_reason: str | None = None  # one of WITHDRAWAL_REASONS while withdrawn
    withdrawn_at: datetime | None = None  # the start of the run that withdrew it; None when unknown


@dataclass
class Group:
    """Every detection on one host whose QID names one CVE."""

    host_id: str
    cve: str
    detections: list[Detection] = field(default_factory=list)

    @property
    def open(self) -> bool:
        return any(d.state == "open" for d in self.detections)

    @property
    def status(self) -> str:
        """open while any detection is; else withdrawn while any left without a fix (qualys-tap#147, #150); else resolved.

        A withdrawn detection beside a fixed one never makes the finding read as remediated: Qualys stopped reporting
        part of it, or the operator set it aside, and that is not a fix.
        """
        if self.open:
            return "open"
        return "withdrawn" if any(d.state == "withdrawn" for d in self.detections) else "resolved"

    def _first_withdrawn(self) -> Detection | None:
        """The detection withdrawn first, which gives a withdrawn finding its reason and time; None unless withdrawn.

        First withdrawn wins (atc2, 2026-12-11): ordered by the start of the run that withdrew it, then QID and unique
        id, so what a finding was given when it was withdrawn stays on every later run. A detection whose withdrawing
        run is not known sorts last.
        """
        if self.status != "withdrawn":
            return None
        return min(
            (d for d in self.detections if d.state == "withdrawn"),
            key=lambda d: (d.withdrawn_at is None, d.withdrawn_at or datetime.min, int(d.qid) if d.qid.isdigit() else 0, d.qid, d.unique_vuln_id),
        )

    @property
    def withdrawal_reason(self) -> str | None:
        """Why a withdrawn finding left the open set, in compliance_core's convention; None unless withdrawn."""
        first = self._first_withdrawn()
        return FINDING_WITHDRAWAL_REASON.get(first.withdrawal_reason or "") if first else None

    @property
    def withdrawn_at(self) -> str | None:
        """When a withdrawn finding was withdrawn, as an ISO date-time; None unless withdrawn, or when not known.

        The start of the run that withdrew the detection withdrawn first (George, Q56 option i; atc2 2026-12-12).
        """
        first = self._first_withdrawn()
        return first.withdrawn_at.isoformat() if first and first.withdrawn_at else None

    @property
    def read_this_run(self) -> bool:
        return any(d.ref is not None for d in self.detections)

    def packages(self) -> dict[PackageKey, str | None]:
        """The packages parsers were sure of across the group, each with the required version its rows gave.

        A row with no required version never hides one another row gave. Where rows disagree there is no single
        answer, so none is given: no version is chosen by string order, which would put ``10.0`` before ``9.0``.
        """
        versions: dict[PackageKey, set[str]] = {}
        for detection in self.detections:
            for observation in detection.package_observations or []:
                key = package_key(observation)
                if key is not None:
                    required = observation.get("required_version")
                    required = without_arch(key[0], required) if isinstance(required, str) else None
                    versions.setdefault(key, set()).update([required] if required else [])
        return {key: (next(iter(found)) if len(found) == 1 else None) for key, found in versions.items()}

    def carriers(self) -> list[PackageKey]:
        """Every package parsers resolved for the finding, sorted; empty means the host carries it (req-qualys-neutral-3).

        Ruled 2026-11-29 (Q57a, replacing Q7b): several binary packages built from one source (``kernel``,
        ``kernel-tools``) each carry the finding, so the components to update are named rather than collapsed to
        the host.
        """
        return sorted(self.packages())

    def fixed_version(self) -> str | None:
        """The one required version every carrying package's rows give, or None.

        A package whose rows give none, or carriers that disagree, leave no single fix: none is chosen.
        """
        found = set(self.packages().values())
        return next(iter(found)) if len(found) == 1 and None not in found else None


def group(detections_by_host: dict[str, list[Detection]], cves_by_qid: dict[str, list[str]]) -> list[Group]:
    """The (host, CVE) groups, in a stable order; a CVE id the record cannot hold makes none (-4)."""
    groups: dict[tuple[str, str], Group] = {}
    for host_id in sorted(detections_by_host):
        for detection in detections_by_host[host_id]:
            for cve in cves_by_qid.get(detection.qid, []):
                if usable_vuln_id(cve):
                    groups.setdefault((host_id, cve), Group(host_id, cve)).detections.append(detection)
    return [groups[k] for k in sorted(groups)]


def _severity(detections: Iterable[Detection]) -> int | None:
    levels = [int(d.severity) for d in detections if isinstance(d.severity, str) and d.severity.isdigit()]
    return max(levels) if levels else None


def finding_node(ref: str, subscription_key: str, host_name: str, grp: Group, dimensions: dict[str, str], first_detected_at: str | None) -> dict[str, Any]:
    """The neutral finding for one host and CVE. ``dimensions`` are compliance_core's defaults: no ``qualys.*`` (-6)."""
    name = f"{grp.cve} on {host_name}"[:_MAX_NAME]
    severity = _severity(grp.detections)
    node: dict[str, Any] = {
        **finding_key(subscription_key, grp.host_id, grp.cve),
        "name": name,
        "summary": (f"Qualys severity {severity}" if severity is not None else "")[:_MAX_SUMMARY],
        "status": grp.status,
        # Always sent: null clears a reason and its time when the finding reopens or is resolved.
        "withdrawal_reason": grp.withdrawal_reason,
        "withdrawn_at": grp.withdrawn_at,
        # Left out where Qualys gave no first-found time, so a stored value is kept.
        **({"first_detected_at": first_detected_at} if first_detected_at else {}),
    }
    return {"entity": {"ref": ref, "entity_type": FINDING_TYPE, "name": name, "dimensions": dict(dimensions)}, "node": node}


def vulnerability_node(ref: str, vuln_id: str, dimensions: dict[str, Any], scores: dict[str, Any]) -> dict[str, Any]:
    """The shared record: its id, and Qualys's score where it has none (-4, -5).

    ``dimensions`` are the type's defaults for a record being created and the record's own, as the grid holds
    them, for a record being given a score: a fill sends the held ones back unchanged.
    """
    return {"entity": {"ref": ref, "entity_type": VULNERABILITY_TYPE, "name": vuln_id, "dimensions": dict(dimensions)}, "node": {"vuln_id": vuln_id, **scores}}


def package_node(ref: str, key: PackageKey, dimensions: dict[str, str]) -> dict[str, Any]:
    """An absent package, created with its key fields and no others (ruled Q8b, req-qualys-package-link-2)."""
    return {
        # The envelope name is the package's own name field: the importer refuses one that differs from the payload.
        "entity": {"ref": ref, "entity_type": PACKAGE_TYPE, "name": key[2], "dimensions": dict(dimensions)},
        "node": {"ecosystem": key[0], "distro": key[1], "name": key[2], "version": key[3]},
    }


def found_on_claim(subscription_key: str, host_id: str, cve_id: str, *, complete: bool = True) -> dict[str, Any]:
    """This run's statement that the host it sends is the whole of where the finding was found (req-qualys-found-on-4).

    The anchor is the finding, which only qualys writes, so its found-on edges are qualys's alone: when the finding's
    host changes (another instance, or no instance any more), the complete claim retires the edge to the old host,
    which itself stays live (another writer's, or still in use). ``complete`` false proposes no removal.
    """
    return {
        "edge_type": FOUND_ON,
        "anchor": {"entity_type": FINDING_TYPE, "key": finding_key(subscription_key, host_id, cve_id)},
        "direction": "outbound",
        "read": "complete" if complete else "partial",
    }


def authority_claim(subscription_key: str, host_id: str, cve_id: str, *, complete: bool = True) -> dict[str, Any]:
    """This run's statement that the carrier it sends is the finding's whole set of carriers (req-qualys-neutral-3).

    ``complete`` false (a run that skipped an entry) makes the claim ``partial``, which proposes no removal.
    """
    return {
        "edge_type": CARRIES,
        "anchor": {"entity_type": FINDING_TYPE, "key": finding_key(subscription_key, host_id, cve_id)},
        "direction": "inbound",
        "read": "complete" if complete else "partial",
    }


def details_claim(subscription_key: str, host_id: str, cve_id: str, *, complete: bool = True) -> dict[str, Any]:
    """This run's statement that the detections it sends are every detection detailing the finding (qualys-tap#149).

    ``DETAILS_COMPLIANCE_FINDING`` is qualys's own edge, so a complete claim retires only a detection that no longer
    names the finding's CVE. ``complete`` false proposes no removal.
    """
    return {
        "edge_type": DETAILS,
        "anchor": {"entity_type": FINDING_TYPE, "key": finding_key(subscription_key, host_id, cve_id)},
        "direction": "inbound",
        "read": "complete" if complete else "partial",
    }
