"""Re-runs converge: a read run again over an unchanged Qualys changes nothing on the grid (X7, atc2 2026-12-12).

Each case is one of the QLY issues fixed for re-runs (qualys-tap#145-#150). The case's setup reads bring the grid to
the state its fix produces; then the same read runs twice, and the second must write no history row on any type it
reads into and leave exactly the same live edges. Every run goes through the real GRIFT importer under a stamped run
batch, and its edge-authority claims are applied the way core's reconcile applies them with authority armed
(``tap_grid/reconcile.py:_apply_edge_authority``), as ``test_qualys_reference_claims.py`` does.

The run's own records change on every run by design and are left out of the count: the scan run is minted per run
(``QualysScanRun``) with its ``RUN_OF_SUBSCRIPTION`` edge, each run writes under its own batches, and the subscription
carries the run's watermark and complete-read times.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import pytest
import tap_plugin.aws_core.models  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from django.apps import apps
from tap_plugin.qualys import neutral
from tap_plugin.qualys.decompose import COMPLETE, WINDOW, Run, decompose, documents
from tap_plugin.qualys.identity import subscription_key
from tap_plugin.qualys.models import QualysScanRun, QualysSubscription
from tap_plugin.qualys.parse import parse_detection_page
from tap_plugin.qualys.store import GridStore
from tap_plugin.qualys.tests.test_qualys_neutral import FIXTURES, _body, _kb, _vuln

from tap_grid.batch import create_batch
from tap_grid.caller_context import CallerContext, get_caller_context, set_caller_context
from tap_grid.grift.importer import grift_import
from tap_grid.models import Batch, Edge, Entity
from tap_grid.reconcile import RUN_CONFIG_KEY, _apply_edge_authority, run_config
from tap_grid.registry import get_model_class
from tap_grid.services import create_node

KEY = subscription_key("acme")
HOST = "https://qualysapi.qg2.apps.qualys.com"
EC2 = "TRACKS_EC2_INSTANCE__qualys"
INSTANCE = "i-0abc123def4567890"
OTHER = "i-0fedcba9876543210"
_PER_RUN = {QualysScanRun, QualysSubscription, Batch}
RUN_EDGE = "RUN_OF_SUBSCRIPTION__qualys"

# The assembled page's host 1001 carries 6666666 (Active), 38170 (Fixed), 11827 (Re-Opened, IS_IGNORED 1) and 45038.
_KB = _kb(_vuln("6666666", "CVE-1"), _vuln("38170"), _vuln("11827", "CVE-2"), _vuln("45038"))
# QLY-1: 6666666 names two CVEs, so neither takes its score; 11827 names one and gives CVE-2 its own.
_KB_MULTI = _kb(_vuln("6666666", "CVE-1", "CVE-3", v3="10.0"), _vuln("38170"), _vuln("11827", "CVE-2", v3="4.0"), _vuln("45038"))
# QLY-2: the knowledge base returns 6666666 and 45038 with no CVE_LIST.
_KB_NO_CVE = _kb(_vuln("6666666"), _vuln("38170"), _vuln("11827", "CVE-2"), _vuln("45038"))


def _without_11827() -> bytes:
    body = _body()
    start = body.index(b"<DETECTION>\n<UNIQUE_VULN_ID>7000003</UNIQUE_VULN_ID>")
    return body[:start] + body[body.index(b"</DETECTION>", start) + len(b"</DETECTION>\n"):]


@dataclass
class Read:
    body: bytes
    kb: list[Any] = field(default_factory=lambda: _KB)
    kind: str = COMPLETE
    absence: bool = False
    ignored: bool = False


def _load(read: Read, hour: int) -> None:
    """One run of ``read``, batch by batch as a live run writes it, with its claims applied as an armed core would."""
    at = datetime(2026, 12, 12, hour, tzinfo=UTC)
    run = Run(api_host=HOST, instance_name="acme", source="file", read_kind=read.kind, started_at=at, read_at=at, applied_filter={},
              absence_retires=read.absence, ignored_leaves_open_set=read.ignored)
    lifecycle = create_batch(source="t:run", name="run", description="a qualys run",
                             metadata={RUN_CONFIG_KEY: run_config(authority_off="none", budget=0, collector="qualys")})
    prior = get_caller_context()
    set_caller_context(CallerContext(user=prior.user if prior else None, batch_id=str(lifecycle.entity_id)))
    try:
        produced = {str(lifecycle.entity_id)}
        for doc in documents(decompose(run, [parse_detection_page(read.body)], read.kb, GridStore()), run):
            imported = grift_import(doc)
            assert not imported.errors, imported.errors
            produced |= {str(b.batch_entity_id) for b in imported.imported_batches}
        _apply_edge_authority(lifecycle, produced_batches=produced)
    finally:
        set_caller_context(prior)


def _history() -> dict[str, int]:
    """History rows per tracked type, leaving out the records every run changes by design."""
    counts = {}
    for model in apps.get_models():
        tracked = getattr(model, "history", None)
        if tracked is None or model in _PER_RUN or not hasattr(tracked, "model"):
            continue
        rows = tracked.model.objects.exclude(edge_type=RUN_EDGE) if model is Edge else tracked.model.objects
        counts[model._meta.label] = rows.count()
    return counts


def _live_edges() -> set[tuple[str, Any, Any]]:
    live = set(Entity.objects.filter(deleted_at__isnull=True).values_list("id", flat=True))
    return {(e.edge_type, e.from_entity_id, e.to_entity_id) for e in Edge.objects.filter(entity_id__in=live).exclude(edge_type=RUN_EDGE)}


def _instances(*ids: str) -> None:
    for instance_id in ids:
        created = create_node("aws_core__aws_ec2_instance", {"instance_id": instance_id, "name": instance_id, "state": "running"})
        assert created.success, created


# Each case: the setup reads that bring the grid to its fixed state, then the read run twice.
CASES = {
    "QLY-1 multi-CVE QID": ([], Read(_body(), _KB_MULTI)),
    "QLY-2 no CVE_LIST": ([Read(_body(), _KB_NO_CVE)], Read(_body().replace(b"<STATUS>Active</STATUS>", b"<STATUS>Fixed</STATUS>"), _KB_NO_CVE)),
    "QLY-3 detection absent": ([Read(_body())], Read(_without_11827(), absence=True)),
    "QLY-3 host absent": ([Read(_body())], Read((FIXTURES / "hld-documented.xml").read_bytes(), absence=True)),
    "QLY-4 window after complete": ([Read(_body())], Read(_body(), kind=WINDOW)),
    "QLY-5 instance changed": ([Read(_body())], Read(_body().replace(INSTANCE.encode(), OTHER.encode()))),
    "QLY-7 ignored": ([Read(_body())], Read(_body(), ignored=True)),
    "QLY-7 un-ignored": ([Read(_body(), ignored=True)], Read(_body().replace(b"<IS_IGNORED>1</IS_IGNORED>", b"<IS_IGNORED>0</IS_IGNORED>"), ignored=True)),
}


@pytest.mark.django_db
class TestRerunConverges:
    @pytest.mark.parametrize("case", list(CASES))
    def test_the_same_read_again_changes_nothing(self, case: str) -> None:
        _instances(INSTANCE, OTHER)
        setup, read = CASES[case]
        for hour, step in enumerate(setup, start=10):
            _load(step, hour)
        _load(read, 18)
        history, edges = _history(), _live_edges()
        _load(read, 19)
        after = _history()
        assert {label: after[label] - n for label, n in history.items() if after[label] != n} == {}
        assert _live_edges() == edges


def _score(cve: str) -> Any:
    return get_model_class(neutral.VULNERABILITY_TYPE).objects.get(vuln_id=cve).cvss_score


@pytest.mark.django_db
class TestMultiCveTwice:
    def test_a_multi_cve_qid_scores_none_of_its_cves_on_either_run(self) -> None:
        # qualys-tap#146: neither run gives CVE-1 or CVE-3 the QID's 10.0; CVE-2 keeps the 4.0 its own QID gives.
        for hour in (18, 19):
            _load(Read(_body(), _KB_MULTI), hour)
            assert {cve: _score(cve) for cve in ("CVE-1", "CVE-2", "CVE-3")} == {"CVE-1": None, "CVE-2": 4.0, "CVE-3": None}


@pytest.mark.django_db
class TestInstanceChangedTwice:
    def test_a_host_that_changed_instance_tracks_only_the_new_one(self) -> None:
        # qualys-tap#149: run two's complete claim retires the edge to the instance run one linked.
        _instances(INSTANCE, OTHER)
        _load(Read(_body()), 18)
        _load(Read(_body().replace(INSTANCE.encode(), OTHER.encode())), 19)
        live = {Entity.objects.get(id=to).natural_key for kind, _, to in _live_edges() if kind == EC2}
        held = get_model_class("aws_core__aws_ec2_instance").objects.get(instance_id=OTHER).entity.natural_key
        assert live == {held}
