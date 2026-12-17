"""What the grid already holds for one subscription: the reads a run makes before it writes.

All reads go through the models' default managers, which exclude tombstoned rows and are guarded to a bound
actor (a collector task or the load command binds one).
"""

import contextlib
from collections.abc import Iterable, Iterator
from typing import Any

from django.apps import apps
from django.db import DatabaseError, connection
from django.forms.models import model_to_dict
from tap_plugin.qualys import neutral
from tap_plugin.qualys.aws_mint import BATCH_SOURCE, Holding
from tap_plugin.qualys.models.detection import QualysDetection
from tap_plugin.qualys.models.host import QualysHost
from tap_plugin.qualys.models.qid import QualysQid
from tap_plugin.qualys.models.scan_run import QualysScanRun
from tap_plugin.qualys.models.subscription import QualysSubscription
from tap_plugin.qualys.models.tag import QualysTag

from tap_grid.dimension_names import view

_HOST_PAYLOAD = [f.name for f in QualysHost._meta.concrete_fields if f.name in QualysHost.FIELD_CRUD_SCHEMA]
_TAG_PAYLOAD = [f.name for f in QualysTag._meta.concrete_fields if f.name in QualysTag.FIELD_CRUD_SCHEMA]
_SUB_PAYLOAD = [f.name for f in QualysSubscription._meta.concrete_fields if f.name in QualysSubscription.FIELD_CRUD_SCHEMA]
_DETECTION_PAYLOAD = [f.name for f in QualysDetection._meta.concrete_fields if f.name in QualysDetection.FIELD_CRUD_SCHEMA]


def _payload(row: Any, names: list[str]) -> dict[str, Any]:
    """A row's writable fields as a GRIFT payload: datetimes as ISO strings, everything else as stored."""
    out = {}
    for name, value in model_to_dict(row, fields=names).items():
        out[name] = value.isoformat() if hasattr(value, "isoformat") else value
    return out


class GridStore:
    """The ``decompose.GridView`` over the live grid."""

    def subscription(self, key: str) -> dict[str, Any] | None:
        row = QualysSubscription.objects.filter(subscription_key=key).first()
        return _payload(row, _SUB_PAYLOAD) if row else None

    def current_hosts(self, key: str) -> dict[str, dict[str, Any]]:
        rows = QualysHost.objects.filter(subscription_key=key).exclude(state="withdrawn")
        return {row.host_id: _payload(row, _HOST_PAYLOAD) for row in rows}

    def host_records(self, key: str, host_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        """The held hosts by id, whatever their state."""
        rows = QualysHost.objects.filter(subscription_key=key, host_id__in=list(host_ids))
        return {row.host_id: _payload(row, _HOST_PAYLOAD) for row in rows}

    def open_detections(self, key: str) -> list[dict[str, Any]]:
        """Every detection the grid holds open for the subscription, as a full payload (qualys-tap#147)."""
        return [_payload(row, _DETECTION_PAYLOAD) for row in QualysDetection.objects.filter(subscription_key=key, state="open")]

    def current_tags(self, key: str) -> dict[str, dict[str, Any]]:
        rows = QualysTag.objects.filter(subscription_key=key).exclude(state="withdrawn")
        return {row.tag_id: _payload(row, _TAG_PAYLOAD) for row in rows}

    def held_qids(self, key: str, qids: Iterable[str]) -> set[str]:
        qids = list(qids)
        if not qids:
            return set()
        return set(QualysQid.objects.filter(subscription_key=key, qid__in=qids).values_list("qid", flat=True))

    def qid_records(self, key: str, qids: Iterable[str]) -> dict[str, dict[str, Any]]:
        qids = list(qids)
        if not qids:
            return {}
        rows = QualysQid.objects.filter(subscription_key=key, qid__in=qids).values("qid", "cve_list", "cvss_v2", "cvss_v3", "kb_returned")
        return {row["qid"]: row for row in rows}

    def host_detections(self, key: str, host_ids: Iterable[str]) -> dict[str, list[dict[str, Any]]]:
        host_ids = list(host_ids)
        if not host_ids:
            return {}
        out: dict[str, list[dict[str, Any]]] = {}
        fields = ("host_id", "qid", "unique_vuln_id", "state", "severity", "first_found_datetime", "package_observations",
                  "withdrawal_reason", "withdrawn_in_run")
        for row in QualysDetection.objects.filter(subscription_key=key, host_id__in=host_ids).values(*fields):
            out.setdefault(row["host_id"], []).append(row)
        return out

    def run_starts(self, key: str, run_ids: Iterable[str]) -> dict[str, Any]:
        ids = list(run_ids)
        if not ids:
            return {}
        rows = QualysScanRun.objects.filter(subscription_key=key, run_id__in=ids, started_at__isnull=False)
        return dict(rows.values_list("run_id", "started_at"))

    def vulnerabilities(self, vuln_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        """Held shared records by exact id; no alias is resolved and no case folded."""
        ids = list(vuln_ids)
        if not ids:
            return {}
        model = apps.get_model("compliance_core", "ComplianceVulnerability")
        rows = model.objects.filter(vuln_id__in=ids).select_related("entity")
        return {row.vuln_id: {"scored": row.cvss_score is not None, "dimensions": dict(view(row.entity.dimensions))} for row in rows}

    def held_packages(self, keys: Iterable[neutral.PackageKey]) -> set[neutral.PackageKey]:
        keys = set(keys)
        if not keys:
            return set()
        model = apps.get_model("computing_core", "Package")
        names = {k[2] for k in keys}
        rows = model.objects.filter(name__in=names).values_list("ecosystem", "distro", "name", "version")
        return {row for row in rows if row in keys}

    def held_findings(self, source_keys: Iterable[str]) -> set[str]:
        keys = list(source_keys)
        if not keys:
            return set()
        model = apps.get_model("compliance_core", "ComplianceFinding")
        return set(model.objects.filter(source="qualys", source_key__in=keys).values_list("source_key", flat=True))

    def default_dimensions(self, entity_type: str) -> dict[str, str]:
        from tap_grid.registry import get_model_class

        return dict(get_model_class(entity_type).DEFAULT_DIMENSIONS)
    def held_keys(self, entity_type: str, keys: Iterable[tuple[str, ...]]) -> set[tuple[str, ...]] | None:
        """Of these natural keys of an aws_core type, those the grid holds (req-qualys-aws); None without aws_core."""
        from tap_grid.registry import get_model_class

        try:
            model = get_model_class(entity_type)
        except (KeyError, LookupError):
            return None
        keys = set(keys)
        if not keys:
            return set()
        from tap_grid.natural_key import constituting_properties, is_dimension, search

        names = model.NATURAL_KEY
        columns = [i for i, name in enumerate(names) if not is_dimension(name)]
        if len(columns) == len(names):
            rows = model.objects.filter(**{f"{names[0]}__in": {k[0] for k in keys}}).values_list(*names)
            return {tuple(row) for row in rows} & keys
        if not columns:
            # Every entry a dimension: no column to narrow by, so each key is looked up as core's search does
            # (containment on the spine's dimensions, served by its GIN index). PR #93 review.
            return {k for k in keys if search(model.objects.all(), dict(zip(names, k, strict=True))).exists()}
        # A key naming a dimension (form 3, unified-systems-com/tap#1355): the value lives on the spine's
        # dimensions, never in a column, so narrow by a column and read each row's key the way core does.
        first = columns[0]
        held = set()
        for row in model.objects.filter(**{f"{names[first]}__in": {k[first] for k in keys}}).select_related("entity"):
            payload = {names[i]: getattr(row, names[i]) for i in columns}
            values = constituting_properties(names, payload, row.entity.dimensions)
            held.add(tuple(values[name] for name in names))
        return held & keys

    def contained_interfaces(self, keys: Iterable[tuple[str, str]]) -> dict[tuple[str, str], tuple[str, list[str]]] | None:
        """Of these computing_core host keys, the live hosts held, each with the live interfaces it contains by
        ``CONTAINS_NETWORK_INTERFACE``; None without computing_core."""
        from tap_grid.models import Edge
        from tap_grid.natural_key import constituting_properties
        from tap_grid.registry import get_model_class

        try:
            model = get_model_class("computing_core__host")
        except (KeyError, LookupError):
            return None
        keys = set(keys)
        if not keys:
            return {}
        names = model.NATURAL_KEY
        out: dict[tuple[str, str], tuple[str, list[str]]] = {}
        for row in model.objects.filter(stable_id__in={k[1] for k in keys}).select_related("entity"):
            values = constituting_properties(names, {"stable_id": row.stable_id}, row.entity.dimensions)
            key = (values[names[0]], values[names[1]])
            if key in keys:
                contained = Edge.objects.filter(from_entity_id=row.entity_id, edge_type="CONTAINS_NETWORK_INTERFACE__computing_core")
                out[key] = (str(row.entity_id), sorted(str(e) for e in contained.values_list("to_entity_id", flat=True)))
        return out

    def has_edge_type(self, slug: str) -> bool:
        from tap_grid.constraints import get_edge_type_constraints

        return get_edge_type_constraints(slug) is not None

    def instance_holdings(self, instance_ids: Iterable[str]) -> dict[str, Any]:
        """Of these ids, the EC2 instances the grid holds, each with whether this plugin holds it (req-qualys-aws-7).

        Who holds an instance is read by :func:`qualys_holds`. Read only; empty without aws_core.
        """
        try:
            instance = apps.get_model("aws_core", "Ec2Instance")
        except LookupError:
            return {}
        ids = list(instance_ids)
        if not ids:
            return {}
        rows = list(instance.objects.filter(instance_id__in=ids).select_related("entity"))
        holds = qualys_holds([r.entity for r in rows])
        return {row.instance_id: Holding(version=row.entity.version, name=row.entity.name, dimensions=dict(row.entity.dimensions),
                                         state=row.state, qualys=holds[row.entity_id]) for row in rows}

    def provider_holdings(self, instance_ids: Iterable[str]) -> list[tuple[str, str, bool | None]]:
        """The provider nodes of these EC2 instances, each as (entity id, entity type, whether this plugin holds it): the
        live instance, and each live network interface ``ATTACHED_TO_INSTANCE`` it and to no other live instance
        (req-qualys-lifecycle-7). An interface is listed only with an instance this plugin holds: one attached to an
        instance another source holds is part of that source's record and is never tombstoned (PR #174 review, round 3).
        Read only; [] without aws_core."""
        from tap_grid.models import Edge, Entity

        try:
            instance = apps.get_model("aws_core", "Ec2Instance")
        except LookupError:
            return []
        ids = list(instance_ids)
        if not ids:
            return []
        rows = list(instance.objects.filter(instance_id__in=ids).select_related("entity"))
        retiring = {r.entity_id for r in rows}
        # Live edges only (the default manager leaves tombstoned ones out). An interface also attached, live, to an
        # instance not being retired is that instance's now, and is left out (PR #174 review).
        links = list(Edge.objects.filter(edge_type=ATTACHED_TO_INSTANCE, from_entity_id__in=Edge.objects.filter(
            edge_type=ATTACHED_TO_INSTANCE, to_entity_id__in=retiring).values("from_entity_id")).values_list("from_entity_id", "to_entity_id"))
        elsewhere = {f for f, t in links if t not in retiring}
        attached = {f for f, t in links if t in retiring} - elsewhere
        instance_holds = qualys_holds([r.entity for r in rows])
        kept = {r.entity_id for r in rows if not instance_holds[r.entity_id]}
        attached -= {f for f, t in links if t in kept}
        interfaces = list(Entity.objects.filter(id__in=attached, entity_type=INTERFACE_TYPE, deleted_at__isnull=True))
        holds = {**instance_holds, **qualys_holds(interfaces)}
        return sorted((str(e.id), e.entity_type, holds[e.id]) for e in [r.entity for r in rows] + interfaces)

    def instances_named_current(self, key: str, instance_ids: Iterable[str], except_hosts: Iterable[str]) -> set[str]:
        """Of these EC2 instance ids, those a current Qualys host still names, in any subscription, other than these hosts
        of subscription ``key`` (req-qualys-lifecycle-7)."""
        ids = list(instance_ids)
        if not ids:
            return set()
        rows = QualysHost.objects.filter(cloud_resource_id__in=ids, state="current").values_list("subscription_key", "host_id", "cloud_resource_id")
        skip = set(except_hosts)
        return {iid for sub, host_id, iid in rows if not (sub == key and host_id in skip)}

    def ec2_instances(self, instance_ids: Iterable[str]) -> set[str] | None:
        """Of these ids, those aws_core holds by exact ``instance_id``; None when aws_core is not installed.

        Read only: this plugin never writes an EC2 instance (req-qualys-ec2-link-2). The model is resolved
        through the app registry, so nothing here imports aws_core where it is absent.
        """
        try:
            instance = apps.get_model("aws_core", "Ec2Instance")
        except LookupError:
            return None
        ids = list(instance_ids)
        if not ids:
            return set()
        return set(instance.objects.filter(instance_id__in=ids).values_list("instance_id", flat=True))


#: aws_core's interface-to-instance edge and the interface type it starts from (req-qualys-lifecycle-7).
ATTACHED_TO_INSTANCE = "ATTACHED_TO_INSTANCE__aws_core"
INTERFACE_TYPE = "aws_core__aws_ec2_network_interface"


def qualys_holds(entities: list[Any]) -> dict[Any, bool | None]:
    """Whether this plugin holds each entity, by its id (req-qualys-aws-7, req-qualys-lifecycle-7).

    Read from the grid itself: the spine's pointers to the batch that last changed it and the batch that last observed
    it (``req-grid-entity-batch-pointers``), and each batch's declared ``source``. Both written by this plugin's batches
    means Qualys holds it: Qualys changes only a node it minted or holds, so the last change being its own means no other
    source has changed it since, and the last observation being its own means no other source has read it since. True
    when both are this plugin's, False when either is another source's, None when a pointer is empty or names a batch
    no longer on the grid.
    """
    from tap_grid.models import Batch

    pointers = {b for e in entities for b in (e.last_changed_batch_id, e.last_observed_batch_id) if b is not None}
    sources = dict(Batch.objects.filter(entity_id__in=pointers).values_list("entity_id", "source"))
    out: dict[Any, bool | None] = {}
    for entity in entities:
        batches = (entity.last_changed_batch_id, entity.last_observed_batch_id)
        known = [sources.get(b) for b in batches if b is not None]
        out[entity.id] = None if len(known) < len(batches) or None in known else all(s == BATCH_SOURCE for s in known)
    return out


def legacy_subscriptions() -> list[str]:
    """The names of held subscriptions still keyed the way v0.18 and earlier keyed them, ``[api_host, label]``.

    Migration 0002 renames the columns but cannot rekey (owner ruling: reload, not rekey), so a grid upgraded in place
    still holds them. A run that wrote beside them would mint the subscription again and leave the old records open,
    the defect the instance name exists to end; so a run refuses while any is held (req-qualys-identity-drift-5).
    """
    from tap_plugin.qualys.identity import subscription_key

    rows = QualysSubscription.objects.values_list("instance_name", "subscription_key")
    return sorted(name for name, key in rows if key != subscription_key(name))


def newest_read_time(key: str) -> Any:
    """The latest read time any run of the subscription recorded, file or live; None before any run.

    A run's ``read_at`` is Qualys's own response time for a file run and the run's start for a live one; the
    manifest's ``created_at`` is never used (req-qualys-file-import-4).
    """
    row = QualysScanRun.objects.filter(subscription_key=key, read_at__isnull=False).order_by("-read_at").first()
    return row.read_at if row else None


@contextlib.contextmanager
def hold_subscription(key: str) -> Iterator[None]:
    """A per-subscription advisory lock held across a run's grid reads and every batch of its write.

    The file load and the live collector take the same lock, so two writes to one subscription never both read
    the held state before either writes. It is a session lock, not a transaction lock, because a run is written
    as several batches, each its own transaction (req-qualys-chunked-write). A session that ends releases it.
    """
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_lock(hashtextextended(%s, 0))", [f"qualys-load:{key}"])
    try:
        yield
    finally:
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))", [f"qualys-load:{key}"])
        except DatabaseError:
            # The unlock could not be sent. A persistent connection would keep the lock for its whole life, so end
            # the session, which releases it; inside a caller's transaction (a test) it ends with that session.
            if not connection.in_atomic_block:
                connection.close()


def reconcile_armed(collector_entity_id: Any) -> bool:
    """Whether an operator armed reconcile authority on this Collector (``manage.py arm_reconcile``; qualys-tap#151).

    Core applies a run's edge-authority claims only under it, and it is off until an operator arms it (George,
    Q47a: arming stays a manual operator act).
    """
    from tap_cares.models import Collector

    return Collector.objects.filter(entity_id=collector_entity_id, reconcile_authority=True).exists()
