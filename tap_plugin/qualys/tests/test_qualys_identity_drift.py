"""Identity drift: one subscription, named by its envelope, reached somewhere new (req-qualys-identity-drift).

Owner rulings IR1, IR2, IR4, ID3 and ID5 (tap's handoffs/2026-12-07-instance-identity/RULING.md): the envelope's
``instance_name`` is the whole key, so a subscription reached at another API or gateway host is still the one
subscription. The host it was last reached at is recorded on the node, and a run reaching it somewhere else writes
everything it read but resolves nothing by absence: no withdrawal, every claim partial, the watermark and standing
scope held, and the scope ends partial with reason ``identity_drift``. The next run compares against the new host,
so a hold lasts exactly one run.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from tap_plugin.qualys.decompose import COMPLETE, NARROWER, Run, decompose
from tap_plugin.qualys.identity import subscription_key
from tap_plugin.qualys.tests import runconfig
from tap_plugin.qualys.tests.test_qualys_decompose import KEY, FakeGrid, _complete_pages, _kb, _nodes

HOST = "https://qualysapi.qg2.apps.qualys.com"
OTHER = "https://qualys-proxy.corp.example:8443"
GATEWAY = "https://gateway.qg2.apps.qualys.com"
STARTED = datetime(2026, 12, 8, 12, tzinfo=UTC)
STORED_HOST = {"subscription_key": KEY, "host_id": "2002", "ip": "10.0.9.9", "dns": None, "state": "current", "os": "Amazon Linux 2"}
HELD = {
    "instance_name": "acme",
    "last_reached_api_host": HOST,
    "last_reached_gateway_host": GATEWAY,
    "subscription_key": KEY,
    "standing_scope": {},
    "watermark": "2026-12-01T00:00:00+00:00",
    "last_complete_read_at": "2026-12-01T00:00:00+00:00",
}


def _live(api_host: str = HOST, gateway_host: str | None = GATEWAY, **kw: Any) -> Run:
    """A whole live read of the unscoped subscription: complete, walked to its end, the watermark's to move."""
    kw.setdefault("standing_scope", {})
    return Run(api_host=api_host, instance_name="acme", source="api", read_kind=COMPLETE, started_at=STARTED, read_at=STARTED,
               applied_filter={}, walk_complete=True, gateway_host=gateway_host, **kw)


def _sub(result: Any) -> dict[str, Any]:
    (sub,) = _nodes(result, "qualys__qualys_subscription")
    return sub


def _grid() -> FakeGrid:
    return FakeGrid(hosts={"2002": dict(STORED_HOST)}, sub=dict(HELD))


@pytest.mark.spec("req-qualys-identity-drift-1")
class TestTheNameIsTheKey:
    def test_another_host_keys_the_same_subscription(self) -> None:
        # IR1, IR2: no host is in the key, so the subscription and every record keyed by it are the same.
        assert subscription_key("acme") == KEY
        result = decompose(_live(OTHER), _complete_pages(), _kb(), _grid())
        assert _sub(result)["subscription_key"] == KEY
        assert {n["subscription_key"] for n in _nodes(result, "qualys__qualys_host")} == {KEY}


@pytest.mark.spec("req-qualys-identity-drift-2")
class TestAnAddressChangeResolvesNothingByAbsence:
    @pytest.mark.parametrize(("api_host", "gateway_host", "field"), [(OTHER, GATEWAY, "last_reached_api_host"),
                                                                     (HOST, "https://gateway.qg3.apps.qualys.com", "last_reached_gateway_host")])
    def test_a_moved_host_withdraws_nothing_and_says_what_moved(self, api_host: str, gateway_host: str, field: str) -> None:
        result = decompose(_live(api_host, gateway_host), _complete_pages(), _kb(), _grid())
        assert [d["field"] for d in result.identity_drift] == [field]
        assert not [h for h in _nodes(result, "qualys__qualys_host") if h["host_id"] == "2002"]
        assert result.read_kind == NARROWER and "hosts_withdrawn" not in result.counters
        (run,) = _nodes(result, "qualys__qualys_scan_run")
        assert "IDENTITY_DRIFT" in {w["code"] for w in run["warnings"]}

    def test_the_watermark_last_complete_read_and_standing_scope_are_held(self) -> None:
        result = decompose(_live(OTHER, standing_scope={"tag_ids": [7]}), _complete_pages(), _kb(), _grid())
        sub = _sub(result)
        assert not result.watermark_advanced
        assert sub["watermark"] == HELD["watermark"] and sub["last_complete_read_at"] == HELD["last_complete_read_at"]
        assert sub["standing_scope"] == {}

    def test_every_claim_is_partial(self) -> None:
        result = decompose(_live(OTHER), _complete_pages(), _kb(), _grid())
        assert result.authority and all(claim.get("read") == "partial" for claim in result.authority)

    def test_everything_read_is_still_written_and_the_new_host_recorded(self) -> None:
        moved = decompose(_live(OTHER), _complete_pages(), _kb(), _grid())
        same = decompose(_live(HOST), _complete_pages(), _kb(), _grid())
        read = {n["host_id"] for n in _nodes(same, "qualys__qualys_host")} - {"2002"}
        assert {n["host_id"] for n in _nodes(moved, "qualys__qualys_host")} == read
        assert len(_nodes(moved, "qualys__qualys_detection")) == len(_nodes(same, "qualys__qualys_detection"))
        assert _sub(moved)["last_reached_api_host"] == OTHER and _sub(moved)["last_reached_gateway_host"] == GATEWAY


@pytest.mark.spec("req-qualys-identity-drift-2")
def test_a_moved_host_withdraws_nothing_by_absence_even_where_absence_retires() -> None:
    # qualys-tap#160: with absence_retires on, an open detection on a host the read did not return is withdrawn by a
    # read from the recorded host, and left alone by the same read from another one, which is no longer complete.
    def grid() -> FakeGrid:
        held = _grid()
        held.open_detection_rows = [{"subscription_key": KEY, "host_id": "2002", "qid": "38170", "unique_vuln_id": "9001",
                                     "state": "current", "severity": 3}]
        return held

    moved = decompose(_live(OTHER, absence_retires=True), _complete_pages(), _kb(), grid())
    assert moved.identity_drift and moved.read_kind == NARROWER
    assert not {"detections_withdrawn_absent", "detections_withdrawn_host_absent"} & set(moved.counters)
    assert not [d for d in _nodes(moved, "qualys__qualys_detection") if d.get("state") == "withdrawn"]

    same = decompose(_live(HOST, absence_retires=True), _complete_pages(), _kb(), grid())
    assert not same.identity_drift and same.read_kind == COMPLETE
    assert same.counters["detections_withdrawn_host_absent"] == 1
    (gone,) = [d for d in _nodes(same, "qualys__qualys_detection") if d.get("state") == "withdrawn"]
    assert (gone["host_id"], gone["withdrawal_reason"]) == ("2002", "host absent from a complete read")


@pytest.mark.spec("req-qualys-identity-drift-3")
class TestWhatIsNotDrift:
    def test_the_same_hosts_withdraw_as_before(self) -> None:
        result = decompose(_live(HOST), _complete_pages(), _kb(), _grid())
        assert not result.identity_drift and result.counters["hosts_withdrawn"] == 1 and result.watermark_advanced

    def test_a_first_run_has_nothing_to_compare(self) -> None:
        result = decompose(_live(OTHER), _complete_pages(), _kb(), FakeGrid())
        assert not result.identity_drift and _sub(result)["last_reached_api_host"] == OTHER

    def test_a_file_run_names_no_gateway_and_keeps_the_recorded_one(self) -> None:
        file_run = Run(api_host=HOST, instance_name="acme", source="file", read_kind=COMPLETE, started_at=STARTED, read_at=STARTED, applied_filter={})
        result = decompose(file_run, _complete_pages(), _kb(), _grid())
        assert not result.identity_drift and _sub(result)["last_reached_gateway_host"] == GATEWAY

    def test_the_account_is_a_record_never_drift(self) -> None:
        # A changed install id is core's to refuse before any batch (ID6); here it is only recorded.
        result = decompose(_live(HOST, account="powered_by:USPOD1:other"), _complete_pages(), _kb(),
                           FakeGrid(hosts={"2002": dict(STORED_HOST)}, sub={**HELD, "last_account": "powered_by:USPOD1:first"}))
        assert not result.identity_drift and _sub(result)["last_account"] == "powered_by:USPOD1:other"


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-identity-drift-4")
def test_a_run_reached_somewhere_new_ends_partial_and_the_next_one_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    from tap_plugin.qualys.models import QualysSubscription
    from tap_plugin.qualys.tests.test_qualys_collector import PASSWORD, Router, _codes, _collector, _sealed

    # The gateway host moves: the recorded pages link onward on the platform's API host, which a run through another
    # API host would rightly refuse to follow, so the API-host case is held to decompose above.
    def run_at(gateway_host: str) -> Any:
        runconfig.install(monkeypatch, {"api_host": HOST, "gateway_host": gateway_host, "username": "acme_ro", "password": PASSWORD,
                                        "account_source": "none"})
        collector = _collector(monkeypatch, Router())
        collector.run()
        return collector

    moved_to = "https://gateway.qg3.apps.qualys.com"
    run_at(GATEWAY)
    before = QualysSubscription.objects.get()
    moved = run_at(moved_to)
    sealed = _sealed(moved)
    assert sealed.conclusion == "partial", sealed.notes
    (scope,) = sealed.report["scopes"]
    assert scope["status"] == "partial" and scope.get("reason") == "identity_drift"
    assert "IDENTITY_DRIFT" in _codes(moved, "warn")
    after = QualysSubscription.objects.get()  # one subscription: the name is the key
    assert after.last_reached_gateway_host == moved_to and after.watermark == before.watermark
    again = run_at(moved_to)
    assert _sealed(again).conclusion == "complete" and "IDENTITY_DRIFT" not in _codes(again, "warn")


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-identity-drift-5")
class TestLegacyKeys:
    """A grid upgraded in place still holds v0.18's [api_host, label] keys: refuse rather than mint beside them."""

    @staticmethod
    def _legacy(monkeypatch: pytest.MonkeyPatch) -> None:
        from tap_plugin.qualys.tests.test_qualys_collector import PASSWORD, Router, _collector

        runconfig.install(monkeypatch, {"api_host": HOST, "username": "acme_ro", "password": PASSWORD, "account_source": "none"})
        _collector(monkeypatch, Router()).run()
        from tap_plugin.qualys.models import QualysSubscription

        # What migration 0002 leaves of a v0.18 row: the name renamed in, the old key kept.
        QualysSubscription.objects.update(subscription_key=f'["{HOST}","acme-prod"]')

    def test_a_live_run_refuses_before_any_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from tap_plugin.qualys.collectors.qualys_collector import QualysCollectorError
        from tap_plugin.qualys.models import QualysScanRun, QualysSubscription
        from tap_plugin.qualys.tests.test_qualys_collector import Router, _codes, _collector, _sealed

        self._legacy(monkeypatch)
        runs = QualysScanRun.objects.count()
        router = Router()
        collector = _collector(monkeypatch, router)
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert router.seen == [] and QualysScanRun.objects.count() == runs and QualysSubscription.objects.count() == 1
        assert "LEGACY_KEYS" in _codes(collector, "error")
        (scope,) = _sealed(collector, raised=True).report["scopes"]
        assert scope["status"] == "failed" and scope.get("reason") == "legacy_keys"

    def test_a_file_load_is_refused(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
        import io

        from django.core.management import CommandError, call_command
        from tap_plugin.qualys.models import QualysScanRun
        from tap_plugin.qualys.tests.test_qualys_load import make_archive

        self._legacy(monkeypatch)
        runs = QualysScanRun.objects.count()
        with pytest.raises(CommandError, match="acme-prod"):
            call_command("qualys_load", str(make_archive(tmp_path)), instance_name="acme-prod", stdout=io.StringIO())
        assert QualysScanRun.objects.count() == runs
