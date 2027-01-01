"""Where a finding was found, and the instance a host is (req-qualys-found-on, req-qualys-aws-6).

The stackarmor_vdr critical path (tap handoffs/2026-12-10-stackarmor-vdr/RULING.md): George chose option a of atc2
Q7 (compliance_core declares a found-on edge from a finding to where it was found, and each scanner writes it) and
option b of atc2 Q9 (aws_core writes the host<->EC2 edge, and qualys also writes it behind its optional aws_core
setting). So every neutral finding carries ``FOUND_ON_COMPLIANCE_TARGET__compliance_core`` to the computing_core host of
its Qualys host, and with the AWS integration on each ``aws-ec2`` host carries ``REPRESENTS_HOST__aws_core`` from its
instance. The host is written for every keyed host a run reads, whether or not host assets were read (atc2 under
George's Q7a and Q8a, 2026-12-10).
"""

from typing import Any

import pytest
import tap_plugin.aws_core.models  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from tap_plugin.qualys import neutral, shared_host
from tap_plugin.qualys.decompose import REPRESENTS_HOST, decompose
from tap_plugin.qualys.tests.test_qualys_decompose import FakeGrid, _kb, _pages, _run

from tap_grid.models import Edge, Entity

INSTANCE = "i-0abc123def4567890"


def _edges(result: Any, edge_type: str) -> list[dict[str, Any]]:
    return [e["edge"] for e in result.edges if e["edge"]["edge_type"] == edge_type]


def _host_refs(result: Any) -> set[str]:
    return {n["entity"]["ref"] for n in result.nodes if n["entity"]["entity_type"] == shared_host.HOST_TYPE}


class _HeldGrid(FakeGrid):
    """A grid that already holds every shared host the run names."""

    def held_keys(self, entity_type: str, keys: Any) -> set[tuple[str, ...]]:
        return set(keys) if entity_type == shared_host.HOST_TYPE else set()


class _AwsGrid(FakeGrid):
    """A grid with aws_core installed (``ec2`` the instances it holds, None for aws_core absent)."""

    def has_edge_type(self, slug: str) -> bool:
        return self.ec2 is not None


@pytest.mark.spec("req-qualys-found-on-1")
class TestFoundOn:
    def test_every_finding_is_found_on_its_host_without_host_assets(self) -> None:
        # No host assets were read, and still every keyed host is written and every finding found on it.
        result = decompose(_run(), _pages(), _kb(), FakeGrid())
        findings = {n["entity"]["ref"] for n in result.nodes if n["entity"]["entity_type"] == neutral.FINDING_TYPE}
        found = _edges(result, neutral.FOUND_ON)
        assert findings and {e["from_ref"] for e in found} == findings and len(found) == len(findings)
        assert {e["to_ref"] for e in found} <= _host_refs(result)
        assert all(e["properties"] == {} for e in found)  # a plain reference
        assert result.counters["findings_found_on"] == len(findings)

    def test_the_ec2_host_is_keyed_by_its_instance(self) -> None:
        result = decompose(_run(), _pages(), _kb(), FakeGrid())
        hosts = [n for n in result.nodes if n["entity"]["entity_type"] == shared_host.HOST_TYPE]
        assert INSTANCE in {n["node"]["stable_id"] for n in hosts}
        assert all(set(n["node"]) <= {"stable_id", "name"} for n in hosts)  # key fields only: the shared-fact rule

    def test_a_host_the_grid_holds_is_named_by_key(self) -> None:
        result = decompose(_run(), _pages(), _kb(), _HeldGrid())
        found = _edges(result, neutral.FOUND_ON)
        assert found and all("to_key" in e and e["to_key"]["entity_type"] == shared_host.HOST_TYPE for e in found)
        assert not _host_refs(result)  # held hosts are never rewritten

    def test_a_host_with_no_shared_key_falls_back_to_fan_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Q11a: a finding with no found-on edge reaches every host that installs the package.
        monkeypatch.setattr(shared_host, "run_records", lambda hosts, subscription: {
            h["host_id"]: (None, h) for h in hosts if isinstance(h.get("host_id"), str)})
        result = decompose(_run(), _pages(), _kb(), FakeGrid())
        assert not _edges(result, neutral.FOUND_ON)
        assert result.counters["findings_found_on_unkeyed"] == result.counters["neutral_findings"]


@pytest.mark.spec("req-qualys-aws-6")
class TestRepresentsHost:
    def test_written_with_the_integration_on_and_the_instance_held(self) -> None:
        result = decompose(_run(aws=True), _pages(), _kb(), _AwsGrid(ec2={INSTANCE}))
        (edge,) = _edges(result, REPRESENTS_HOST)
        assert edge["from_key"] == {"entity_type": "aws_core__aws_ec2_instance", "key": {"instance_id": INSTANCE}}
        assert edge["to_ref"] in _host_refs(result) and edge["properties"] == {}
        assert not [c for c in result.authority if c["edge_type"] == REPRESENTS_HOST]  # aws_core retires it, not qualys

    def test_not_written_with_the_integration_off(self) -> None:
        assert not _edges(decompose(_run(), _pages(), _kb(), _AwsGrid(ec2={INSTANCE})), REPRESENTS_HOST)

    def test_not_written_by_an_aws_core_that_does_not_declare_it(self) -> None:
        # aws_core is optional and unfloored: one older than v0.10.6 has no REPRESENTS_HOST, and GRIFT would refuse it.
        class _Older(_AwsGrid):
            def has_edge_type(self, slug: str) -> bool:
                return slug != REPRESENTS_HOST

        older = decompose(_run(aws=True), _pages(), _kb(), _Older(ec2={INSTANCE}))
        assert not _edges(older, REPRESENTS_HOST) and older.counters["represents_host_undeclared"] == 1

    def test_not_written_without_aws_core(self) -> None:
        absent = decompose(_run(aws=True), _pages(), _kb(), _AwsGrid(ec2=None))
        assert not _edges(absent, REPRESENTS_HOST) and absent.counters["represents_host_aws_core_absent"] == 1

    def test_an_instance_aws_core_does_not_hold_is_minted_and_represents_its_host(self) -> None:
        # The AWS integration mints an absent instance in this run (req-qualys-aws), so the edge is written to it.
        minted = decompose(_run(aws=True), _pages(), _kb(), _AwsGrid(ec2=set()))
        assert [e["from_key"]["key"] for e in _edges(minted, REPRESENTS_HOST)] == [{"instance_id": INSTANCE}]
        assert INSTANCE in {n["node"].get("instance_id") for n in minted.nodes if n["entity"]["entity_type"] == "aws_core__aws_ec2_instance"}


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-found-on-2")
def test_on_the_grid_each_finding_is_found_on_its_host_and_the_instance_represents_it(monkeypatch: pytest.MonkeyPatch) -> None:
    from tap_plugin.qualys.tests import runconfig
    from tap_plugin.qualys.tests.test_qualys_aws import _router
    from tap_plugin.qualys.tests.test_qualys_collector import HOST, PASSWORD, _collector

    runconfig.install(monkeypatch, {"api_host": HOST, "username": "acme_ro", "password": PASSWORD, "sources": {"tags": False},
                                    "integrations": {"aws": True}, "account_source": "none"})
    _collector(monkeypatch, _router()).run()
    entities = {e.id: e for e in Entity.objects.all()}
    found = Edge.objects.filter(edge_type=neutral.FOUND_ON)
    findings = {e.id for e in entities.values() if e.entity_type == neutral.FINDING_TYPE}
    assert found.exists() and {e.from_entity_id for e in found} == findings
    assert {entities[e.to_entity_id].entity_type for e in found} == {shared_host.HOST_TYPE}
    (represents,) = Edge.objects.filter(edge_type=REPRESENTS_HOST)
    assert entities[represents.from_entity_id].entity_type == "aws_core__aws_ec2_instance"
    assert entities[represents.to_entity_id].natural_key == f"aws-ec2|{INSTANCE}"


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-found-on-3")
@pytest.mark.parametrize("host_assets", [False, True], ids=["host-assets-off", "host-assets-on"])
def test_a_host_another_writer_holds_keeps_its_dimensions(monkeypatch: pytest.MonkeyPatch, host_assets: bool) -> None:
    # A GRIFT envelope for a held node replaces it, dimensions included (tap v0.7.1 importer), so qualys must never
    # send one for a host it did not create: it names a held host by key only, with assets read or not (atc2, 2026-12-10).
    from tap_plugin.computing_core import key_dimensions
    from tap_plugin.qualys.tests import runconfig
    from tap_plugin.qualys.tests.test_qualys_collector import HOST, PASSWORD, _collector
    from tap_plugin.qualys.tests.test_qualys_installed_software import _router

    from tap_grid.dimension_names import view
    from tap_grid.registry import get_model_class
    from tap_grid.services import create_node

    held = {key_dimensions.HOST_TYPE: shared_host.EC2_HOST_TYPE, "tap.computing.cloud": "aws"}
    assert create_node(shared_host.HOST_TYPE, {"stable_id": INSTANCE, "name": "web-1", "kind": "virtual_machine"}, dimensions=held).success
    model = get_model_class(shared_host.HOST_TYPE)
    host = model.find_existing(**{key_dimensions.HOST_TYPE_ENTRY: shared_host.EC2_HOST_TYPE, "stable_id": INSTANCE})
    before = (host.entity.version, dict(view(host.entity.dimensions)))
    runconfig.install(monkeypatch, {"api_host": HOST, "username": "acme_ro", "password": PASSWORD, "account_source": "none",
                                    "sources": {"tags": False, "host_assets": host_assets}})
    _collector(monkeypatch, _router()).run()
    host = model.find_existing(**{key_dimensions.HOST_TYPE_ENTRY: shared_host.EC2_HOST_TYPE, "stable_id": INSTANCE})
    host.entity.refresh_from_db()
    assert (host.entity.version, dict(view(host.entity.dimensions))) == before  # never re-enveloped
    assert view(host.entity.dimensions)["tap.computing.cloud"] == "aws" and (host.name, host.kind) == ("web-1", "virtual_machine")
    assert Edge.objects.filter(edge_type=neutral.FOUND_ON, to_entity_id=host.entity_id).exists()
    assert Edge.objects.filter(edge_type=shared_host.INSTALLS_PACKAGE, from_entity_id=host.entity_id).exists() == host_assets


@pytest.mark.spec("req-qualys-found-on-4")
class TestTheClaim:
    """Each finding claims where it was found, so a host that changed leaves no stale edge (req-qualys-found-on-4)."""

    @staticmethod
    def _whole_kb() -> list:
        # Every QID the page names is read, so the host is whole and its claims complete (as test_qualys_neutral does).
        from tap_plugin.qualys.tests.test_qualys_neutral import _kb as kb
        from tap_plugin.qualys.tests.test_qualys_neutral import _vuln

        return kb(_vuln("6666666", "CVE-1"), _vuln("38170"), _vuln("11827"), _vuln("45038"))

    def test_every_finding_claims_its_found_on_whole(self) -> None:
        from tap_plugin.qualys.tests.test_qualys_neutral import _pages as whole_pages

        result = decompose(_run(), whole_pages(), self._whole_kb(), FakeGrid())
        claims = [c for c in result.authority if c["edge_type"] == neutral.FOUND_ON]
        assert claims and len(claims) == result.counters["neutral_findings"]
        assert all((c["direction"], c["read"], c["anchor"]["entity_type"]) == ("outbound", "complete", neutral.FINDING_TYPE) for c in claims)

    def test_a_drifted_run_claims_nothing_complete(self) -> None:
        # Identity drift resolves nothing by absence (owner ruling ID3), the found-on claim included.
        held = {"instance_name": "acme", "last_reached_api_host": "https://elsewhere.example", "subscription_key": '["acme"]'}
        result = decompose(_run(), _pages(), _kb(), FakeGrid(sub=held))
        assert result.identity_drift
        assert {c["read"] for c in result.authority if c["edge_type"] == neutral.FOUND_ON} == {"partial"}

    @pytest.mark.django_db
    def test_after_reconcile_exactly_one_found_on_lives_on_the_new_host(self) -> None:
        # Two runs, the same Qualys host and CVE, keyed on instance A and then instance B, each imported under a stamped
        # run batch, and run two's claims applied the way core's reconcile applies them with authority on
        # (tap_grid/reconcile.py:_apply_edge_authority, as tap_grid/tests/test_reconcile_edge_authority.py calls it).
        from datetime import UTC, datetime

        from tap_plugin.qualys.decompose import COMPLETE, Run, documents
        from tap_plugin.qualys.parse import parse_detection_page
        from tap_plugin.qualys.store import GridStore
        from tap_plugin.qualys.tests.test_qualys_neutral import _body

        from tap_grid.batch import create_batch
        from tap_grid.caller_context import CallerContext, get_caller_context, set_caller_context
        from tap_grid.grift.importer import grift_import
        from tap_grid.reconcile import RUN_CONFIG_KEY, _apply_edge_authority, run_config

        other = "i-0fedcba9876543210"
        for hour, instance in ((18, INSTANCE), (19, other)):
            at = datetime(2026, 12, 10, hour, tzinfo=UTC)
            run = Run(api_host="https://qualysapi.qg2.apps.qualys.com", instance_name="acme", source="file", read_kind=COMPLETE,
                      started_at=at, read_at=at, applied_filter={})
            pages = [parse_detection_page(_body().replace(INSTANCE.encode(), instance.encode()))]
            lifecycle = create_batch(source="t:run", name="run", description="a qualys run",
                                     metadata={RUN_CONFIG_KEY: run_config(authority_off="configuration", budget=0, collector="qualys")})
            prior = get_caller_context()
            set_caller_context(CallerContext(user=prior.user if prior else None, batch_id=str(lifecycle.entity_id)))
            try:
                produced = {str(lifecycle.entity_id)}
                for doc in documents(decompose(run, pages, self._whole_kb(), GridStore()), run):
                    imported = grift_import(doc)
                    assert not imported.errors, imported.errors
                    produced |= {str(b.batch_entity_id) for b in imported.imported_batches}
                if instance == other:
                    _apply_edge_authority(lifecycle, produced_batches=produced)
            finally:
                set_caller_context(prior)
        live_targets = {Entity.objects.get(id=e.to_entity_id).natural_key for e in Edge.objects.filter(edge_type=neutral.FOUND_ON)
                        if Entity.objects.filter(id=e.entity_id, deleted_at__isnull=True).exists()}
        findings = Entity.objects.filter(entity_type=neutral.FINDING_TYPE, deleted_at__isnull=True).count()
        assert live_targets == {f"aws-ec2|{other}"}
        assert sum(Entity.objects.filter(id=e.entity_id, deleted_at__isnull=True).exists()
                   for e in Edge.objects.filter(edge_type=neutral.FOUND_ON)) == findings

    @pytest.mark.django_db
    def test_a_host_that_changed_instance_is_claimed_on_the_new_one_only(self) -> None:
        # Run one finds the CVEs on instance A; run two, the same Qualys host now on instance B. Run two's complete
        # claim asserts exactly the edges to B's host, so core's reconcile retires the edges to A's. A bare import, as
        # here, applies no claim (req-grid-reconcile-edge-authority), so A's edges are still live beside B's.
        from datetime import UTC, datetime

        from tap_plugin.qualys.decompose import COMPLETE, Run, document
        from tap_plugin.qualys.parse import parse_detection_page
        from tap_plugin.qualys.store import GridStore
        from tap_plugin.qualys.tests.test_qualys_neutral import _body

        from tap_grid.grift.importer import grift_import

        other = "i-0fedcba9876543210"
        doc: dict[str, Any] = {}
        for hour, instance in ((18, INSTANCE), (19, other)):
            at = datetime(2026, 12, 10, hour, tzinfo=UTC)
            run = Run(api_host="https://qualysapi.qg2.apps.qualys.com", instance_name="acme", source="file", read_kind=COMPLETE,
                      started_at=at, read_at=at, applied_filter={})
            pages = [parse_detection_page(_body().replace(INSTANCE.encode(), instance.encode()))]
            doc = document(decompose(run, pages, self._whole_kb(), GridStore()), run)
            imported = grift_import(doc)
            assert not imported.errors, imported.errors
        (batch,) = doc["batches"]
        claims = [c for c in batch["edge_cases"]["authority"] if c["edge_type"] == neutral.FOUND_ON]
        assert claims and {c["read"] for c in claims} == {"complete"}
        asserted = [e["edge"] for e in batch["edges"] if e["edge"]["edge_type"] == neutral.FOUND_ON]
        assert {e["to_ref"] for e in asserted} == {f"ch:aws-ec2:{other}"} and len(asserted) == len(claims)
        targets = {Entity.objects.get(id=e.to_entity_id).natural_key for e in Edge.objects.filter(edge_type=neutral.FOUND_ON)}
        assert targets == {f"aws-ec2|{INSTANCE}", f"aws-ec2|{other}"}


@pytest.mark.spec("req-qualys-found-on-5")
class TestRetirementWaitsForTheRebuild:
    """A qualys-host is retired only by a run that rewrites what it carried (req-qualys-found-on-5)."""

    HOSTS = [{"host_id": "1001", "cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE, "os": "Ubuntu 22.04"}]

    class _Grid(FakeGrid):
        def contained_interfaces(self, keys: Any) -> dict:
            return {k: ("old-host", ["old-interface"]) for k in keys}

    def test_a_run_without_this_hosts_inventory_retires_nothing(self) -> None:
        assert shared_host.retirements(self.HOSTS, {}, self._Grid(), '["acme"]') == []

    def test_a_run_that_carries_it_retires_the_old_host(self) -> None:
        assets = {"1001": {"software": [{"name": "bash", "version": "5.1-6ubuntu1"}]}}
        retired = shared_host.retirements(self.HOSTS, assets, self._Grid(), '["acme"]')
        assert [t["entity_id"] for t in retired] == ["old-interface", "old-host"]


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-found-on-5")
def test_an_inventoried_qualys_host_survives_a_detections_only_run(monkeypatch: pytest.MonkeyPatch) -> None:
    # Run one (host assets on) keys host 1001 as a qualys-host with its installs; run two (another configuration of the
    # instance, detections only) sees its instance id. The qualys-host keeps its installs; the new aws-ec2 host is
    # written key-only, and the findings are found on it (req-qualys-found-on-5).
    from tap_plugin.computing_core import key_dimensions
    from tap_plugin.qualys.tests import runconfig
    from tap_plugin.qualys.tests.test_qualys_collector import HOST, PASSWORD, _collector
    from tap_plugin.qualys.tests.test_qualys_installed_software import _router
    from tap_plugin.qualys.tests.test_qualys_qualys_host import STABLE_ID, _page_without_ec2

    from tap_grid.registry import get_model_class

    def run(host_assets: bool, router: Any) -> None:
        runconfig.install(monkeypatch, {"api_host": HOST, "username": "acme_ro", "password": PASSWORD, "account_source": "none",
                                        "sources": {"tags": False, "host_assets": host_assets}})
        _collector(monkeypatch, router).run()

    without_ec2 = _router()
    without_ec2.overrides["page1"] = (200, _page_without_ec2(), {})
    run(True, without_ec2)
    model = get_model_class(shared_host.HOST_TYPE)
    old = model.find_existing(**{key_dimensions.HOST_TYPE_ENTRY: shared_host.QUALYS_HOST_TYPE, "stable_id": STABLE_ID})
    assert old is not None and Edge.objects.filter(edge_type=shared_host.INSTALLS_PACKAGE, from_entity_id=old.entity_id).exists()
    run(False, _router())
    old.entity.refresh_from_db()
    assert old.entity.deleted_at is None
    assert Edge.objects.filter(edge_type=shared_host.INSTALLS_PACKAGE, from_entity_id=old.entity_id).exists()
    new = model.find_existing(**{key_dimensions.HOST_TYPE_ENTRY: shared_host.EC2_HOST_TYPE, "stable_id": INSTANCE})
    assert new is not None and Edge.objects.filter(edge_type=neutral.FOUND_ON, to_entity_id=new.entity_id).exists()
