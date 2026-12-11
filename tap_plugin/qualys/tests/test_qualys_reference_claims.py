"""Claims for the reference edges qualys alone writes, and the warning when no claim can apply (qualys-tap#149, #151).

A host's ``TRACKS_HOST`` and ``TRACKS_EC2_INSTANCE``, a finding's ``DETAILS_COMPLIANCE_FINDING`` and a QID's
``ABOUT_VULNERABILITY`` are qualys's own edges, so a complete claim retires exactly the edge a later read superseded.
The two-run tests apply run two's claims the way core's reconcile does with authority on
(``tap_grid/reconcile.py:_apply_edge_authority``), as ``test_qualys_found_on.py`` does. Core applies them only on a
Collector an operator armed (George, Q47a), and a run whose complete claims would be held says so.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from tap_plugin.qualys import neutral, shared_host
from tap_plugin.qualys.collectors import qualys_collector
from tap_plugin.qualys.decompose import COMPLETE, WINDOW, Run, decompose, documents
from tap_plugin.qualys.models import QualysHost, QualysQid
from tap_plugin.qualys.parse import parse_detection_page
from tap_plugin.qualys.store import GridStore, reconcile_armed
from tap_plugin.qualys.tests.test_qualys_decompose import FakeGrid
from tap_plugin.qualys.tests.test_qualys_neutral import _body, _kb, _pages, _run, _vuln

from tap_grid.batch import create_batch
from tap_grid.caller_context import CallerContext, get_caller_context, set_caller_context
from tap_grid.grift.importer import grift_import
from tap_grid.models import Edge, Entity
from tap_grid.reconcile import RUN_CONFIG_KEY, _apply_edge_authority, run_config

EC2 = "TRACKS_EC2_INSTANCE__qualys"
INSTANCE = "i-0abc123def4567890"
OTHER = "i-0fedcba9876543210"


def _whole_kb(**cves: tuple[str, ...]) -> list[Any]:
    """Every QID on the assembled page returned, each naming the CVEs given (none by default)."""
    return _kb(*(_vuln(qid, *cves.get(f"q{qid}", ())) for qid in ("6666666", "38170", "11827", "45038")))


def _claims(result: Any, edge_type: str) -> list[dict[str, Any]]:
    return [c for c in result.authority if c["edge_type"] == edge_type]


def _two_runs(first: tuple[bytes, list[Any]], second: tuple[bytes, list[Any]]) -> None:
    """Import two complete reads, each under a stamped run batch, and apply the second's claims as core would."""
    for hour, (body, kb) in ((18, first), (19, second)):
        at = datetime(2026, 12, 11, hour, tzinfo=UTC)
        run = Run(api_host="https://qualysapi.qg2.apps.qualys.com", instance_name="acme", source="file", read_kind=COMPLETE,
                  started_at=at, read_at=at, applied_filter={})
        lifecycle = create_batch(source="t:run", name="run", description="a qualys run",
                                 metadata={RUN_CONFIG_KEY: run_config(authority=False, budget=None, collector="qualys")})
        prior = get_caller_context()
        set_caller_context(CallerContext(user=prior.user if prior else None, batch_id=str(lifecycle.entity_id)))
        try:
            produced = {str(lifecycle.entity_id)}
            for doc in documents(decompose(run, [parse_detection_page(body)], kb, GridStore()), run):
                imported = grift_import(doc)
                assert not imported.errors, imported.errors
                produced |= {str(b.batch_entity_id) for b in imported.imported_batches}
            if hour == 19:
                _apply_edge_authority(lifecycle, produced_batches=produced)
        finally:
            set_caller_context(prior)


def _live(edge_type: str) -> list[Edge]:
    return [e for e in Edge.objects.filter(edge_type=edge_type) if Entity.objects.filter(id=e.entity_id, deleted_at__isnull=True).exists()]


class TestClaims:
    def test_each_host_claims_the_reference_edges_it_sent(self) -> None:
        result = decompose(_run(), _pages(), _whole_kb(q6666666=("CVE-1",)), FakeGrid())
        hosts = {e["edge"]["from_ref"][1:] for e in result.edges if e["edge"]["edge_type"] == shared_host.TRACKS_HOST}
        claims = _claims(result, shared_host.TRACKS_HOST)
        assert hosts and {c["anchor"]["key"]["host_id"] for c in claims} == hosts and len(claims) == len(hosts)
        assert all((c["anchor"]["entity_type"], c["direction"], c["read"]) == (QualysHost.ENTITY_TYPE, "outbound", "complete") for c in claims)

    def test_an_instance_link_is_claimed_where_it_was_sent(self) -> None:
        grid = FakeGrid()
        grid.ec2 = {INSTANCE}
        result = decompose(_run(), _pages(), _whole_kb(), grid)
        sent = [e["edge"] for e in result.edges if e["edge"]["edge_type"] == EC2]
        (claim,) = _claims(result, EC2)
        assert sent and claim["anchor"]["key"]["host_id"] == sent[0]["from_ref"][1:] and claim["read"] == "complete"

    def test_no_instance_link_sent_claims_nothing(self) -> None:
        # aws_core does not hold the instance, so no link is sent and no removal is proposed for the host.
        grid = FakeGrid()
        grid.ec2 = set()
        assert _claims(decompose(_run(), _pages(), _whole_kb(), grid), EC2) == []

    def test_every_returned_qid_claims_its_cves(self) -> None:
        result = decompose(_run(), _pages(), _whole_kb(q6666666=("CVE-1",)), FakeGrid())
        claims = _claims(result, neutral.ABOUT_VULNERABILITY)
        assert {c["anchor"]["key"]["qid"] for c in claims} == {"6666666", "38170", "11827", "45038"}
        assert all((c["anchor"]["entity_type"], c["direction"], c["read"]) == (QualysQid.ENTITY_TYPE, "outbound", "complete") for c in claims)

    def test_a_qid_the_knowledge_base_did_not_return_claims_nothing(self) -> None:
        result = decompose(_run(), _pages(), _kb(_vuln("6666666", "CVE-1")), FakeGrid())
        assert {c["anchor"]["key"]["qid"] for c in _claims(result, neutral.ABOUT_VULNERABILITY)} == {"6666666"}

    def test_a_finding_whose_detections_were_all_written_claims_them_whole(self) -> None:
        result = decompose(_run(), _pages(), _whole_kb(q6666666=("CVE-1",), q38170=("CVE-1",)), FakeGrid())
        (claim,) = _claims(result, neutral.DETAILS)
        assert (claim["direction"], claim["read"]) == ("inbound", "complete")

    def test_a_held_detection_not_read_this_run_keeps_the_claim_partial(self) -> None:
        # A window read: the grid holds another detection on the host naming the CVE, which this run did not return.
        grid = FakeGrid()
        grid.detection_rows = {"1001": [{"qid": "90000", "unique_vuln_id": "1", "state": "open", "severity": "5", "first_found_datetime": None, "package_observations": None}]}
        grid.qid_rows = {"90000": {"qid": "90000", "cve_list": [{"id": "CVE-1"}], "cvss_v2": None, "cvss_v3": None, "kb_returned": True}}
        (claim,) = _claims(decompose(_run(WINDOW), _pages(), _whole_kb(q6666666=("CVE-1",)), grid), neutral.DETAILS)
        assert claim["read"] == "partial"

    def test_a_partly_read_run_claims_its_hosts_partial(self) -> None:
        pages = _pages(**{"<UNIQUE_VULN_ID>7000003</UNIQUE_VULN_ID>": "<UNIQUE_VULN_ID>not-a-number-" + "x" * 300 + "</UNIQUE_VULN_ID>"})
        result = decompose(_run(), pages, _whole_kb(), FakeGrid())
        assert {c["read"] for c in _claims(result, shared_host.TRACKS_HOST)} == {"partial"}


@pytest.mark.django_db
class TestTwoRuns:
    def test_a_host_that_changed_instance_tracks_only_the_new_shared_host(self) -> None:
        kb = _whole_kb(q6666666=("CVE-1",))
        _two_runs((_body(), kb), (_body().replace(INSTANCE.encode(), OTHER.encode()), kb))
        assert {Entity.objects.get(id=e.to_entity_id).natural_key for e in _live(shared_host.TRACKS_HOST)} == {f"aws-ec2|{OTHER}"}

    def test_a_qid_that_names_other_cves_is_about_only_them(self) -> None:
        _two_runs((_body(), _whole_kb(q6666666=("CVE-1",))), (_body(), _whole_kb(q6666666=("CVE-2",))))
        about = {Entity.objects.get(id=e.to_entity_id).name for e in _live(neutral.ABOUT_VULNERABILITY)}
        assert about == {"CVE-2"}

    def test_a_detection_whose_qid_stopped_naming_the_cve_no_longer_details_it(self) -> None:
        _two_runs((_body(), _whole_kb(q6666666=("CVE-1",), q38170=("CVE-1",))), (_body(), _whole_kb(q6666666=("CVE-1",))))
        details = _live(neutral.DETAILS)
        assert len(details) == 1


@pytest.mark.django_db
class TestUnarmed:
    def test_an_unknown_collector_is_not_armed(self) -> None:
        assert reconcile_armed("00000000-0000-4000-8000-000000000000") is False

    def test_complete_claims_on_an_unarmed_collector_warn(self, monkeypatch: pytest.MonkeyPatch) -> None:
        warned = self._warnings(monkeypatch, armed=False, claims=[{"read": "complete"}, {"read": "partial"}])
        assert [w["message_code"] for w in warned] == ["RECONCILE_AUTHORITY_OFF"]
        assert warned[0]["message_data"]["complete_claims"] == 1

    @pytest.mark.parametrize(("armed", "claims"), [(True, [{"read": "complete"}]), (False, [{"read": "partial"}]), (False, [])])
    def test_no_warning_when_armed_or_nothing_complete(self, monkeypatch: pytest.MonkeyPatch, armed: bool, claims: list[dict[str, str]]) -> None:
        assert self._warnings(monkeypatch, armed=armed, claims=claims) == []

    @staticmethod
    def _warnings(monkeypatch: pytest.MonkeyPatch, *, armed: bool, claims: list[dict[str, str]]) -> list[dict[str, Any]]:
        from tap_cares.run_context import CollectionContext
        from tap_plugin.qualys.tests import runconfig

        config = runconfig.config()
        collector = qualys_collector.QualysCollector(config)
        ctx = CollectionContext(config, collector_class=qualys_collector.QualysCollector, registry_key="qualys", run=None)
        monkeypatch.setattr(qualys_collector, "reconcile_armed", lambda _: armed)
        collector._warn_if_unarmed(ctx, "qualys:acme", claims)
        return ctx.report.entries("warn")
