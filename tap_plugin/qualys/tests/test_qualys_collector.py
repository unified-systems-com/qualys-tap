"""The live collector, end to end, against a fake adapter serving the fixture pages (X5, req-qualys-probe,
req-qualys-detection-read, req-qualys-connection).

The client is the real ReadOnlyClient with its guarded session; only the adapter under it is fake, so every
request in these tests went through the allowlist. No socket is opened.
"""

import base64
import io
import json
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from requests.adapters import HTTPAdapter

from tap_cares.run_context import CollectionContext
from tap_cares.run_report import seal
from tap_grid.grift.importer import grift_import
from tap_plugin.qualys import live
from tap_plugin.qualys.client import (
    DETECTION_PATH,
    GATEWAY_AUTH_PATH,
    KNOWLEDGEBASE_PATH,
    TAG_SEARCH_PATH,
    ReadOnlyClient,
    check_gateway_auth,
    gateway_token_claims,
)
from tap_plugin.qualys.collectors import qualys_collector
from tap_plugin.qualys.tests import runconfig
from tap_plugin.qualys.collectors.qualys_collector import QualysCollector, QualysCollectorError
from tap_plugin.qualys.decompose import COMPLETE, WINDOW
from tap_plugin.qualys.identity import subscription_key
from tap_plugin.qualys.models import QualysDetection, QualysHost, QualysScanRun, QualysSubscription

FIXTURES = Path(__file__).resolve().parent / "fixtures"
HOST = "https://qualysapi.qg2.apps.qualys.com"
KEY = subscription_key("acme-prod")
PASSWORD = "".join(["live", "-", "test", "-", "pw"])


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _without_warning(body: bytes) -> bytes:
    start, end = body.index(b"<WARNING>"), body.index(b"</WARNING>") + len(b"</WARNING>")
    return body[:start] + body[end:]


class Router(HTTPAdapter):
    """Answers by path and parameters, and records every request that reached it."""

    def __init__(self, **overrides: Any) -> None:
        super().__init__()
        self.seen: list[requests.PreparedRequest] = []
        self.overrides = overrides

    def answer(self, request: requests.PreparedRequest) -> tuple[int, bytes, dict[str, str]]:
        parts = urlsplit(request.url)
        query = parse_qs(parts.query)
        headers = {"X-RateLimit-Remaining": "299", "X-RateLimit-Limit": "300"}
        if parts.path == DETECTION_PATH:
            if query.get("truncation_limit") == ["1"]:
                return self.overrides.get("probe", (200, _without_warning(_fixture("hld-ec2-assembled.xml")), headers))
            if "id_min" in query:
                return self.overrides.get("page2", (200, _fixture("hld-documented.xml"), headers))
            return self.overrides.get("page1", (200, _fixture("hld-ec2-assembled.xml"), headers))
        if parts.path == KNOWLEDGEBASE_PATH:
            if "kb" in self.overrides:
                return self.overrides["kb"](query)
            return 200, _fixture("kb-documented.xml"), headers
        if parts.path == TAG_SEARCH_PATH and request.method == "POST":
            if b"<startFromId>" in (request.body or b""):
                return self.overrides.get("tags2", (200, _fixture("tags-synthetic-2.xml"), headers))
            return self.overrides.get("tags1", (200, _fixture("tags-synthetic-1.xml"), headers))
        return 404, b"", {}

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        self.seen.append(request)
        status, body, headers = self.answer(request)
        response = requests.Response()
        response.status_code = status
        response.raw = io.BytesIO(body)
        response.headers.update(headers)
        response.url = request.url
        response.request = request
        return response


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*a: Any, **k: Any) -> None:
        raise AssertionError("these tests must not open a socket")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    def write(scope: dict[str, list[int]] | None = None, interval_hours: int = 168) -> None:
        data: dict[str, Any] = {"api_host": HOST, "subscription": "acme-prod", "username": "acme_ro", "password": PASSWORD,
                                "complete_read_interval_hours": interval_hours}
        if scope:
            data["scope"] = scope
        runconfig.install(monkeypatch, data)
    write()
    return write


def _collector(monkeypatch: pytest.MonkeyPatch, router: Router) -> QualysCollector:
    def factory(api_host: str, username: str, password: str, *, ca_bundle: str | None = None) -> ReadOnlyClient:
        return ReadOnlyClient(api_host, username, password, ca_bundle=ca_bundle, adapter=router, sleep=lambda s: None)

    monkeypatch.setattr(qualys_collector, "client_factory", factory)
    config = runconfig.config()
    collector = QualysCollector(config)
    # Core's own context, as a run gets it; `collector.run()` runs against it and the test reads it afterwards.
    collector.ctx = CollectionContext(config, collector_class=QualysCollector, registry_key="qualys", run=None)

    def submit(doc: dict[str, Any]) -> Any:
        imported = grift_import(doc)
        assert not imported.errors, imported.errors
        return imported

    monkeypatch.setattr(collector.ctx, "submit_grift", submit)
    monkeypatch.setattr(collector, "run", lambda: QualysCollector.run(collector, collector.ctx))
    return collector


def _bare(config: Any) -> QualysCollector:
    """A collector with no transport seam, run against core's context like _collector's."""
    collector = QualysCollector(config)
    collector.ctx = CollectionContext(config, collector_class=QualysCollector, registry_key="qualys", run=None)
    collector.run = lambda: QualysCollector.run(collector, collector.ctx)  # type: ignore[method-assign]
    return collector


def _codes(collector: QualysCollector, level: str) -> list[str]:
    return [e.get("message_code") for e in collector.ctx.report.entries(level)]


def _run_row() -> QualysScanRun:
    return QualysScanRun.objects.filter(subscription_key=KEY).order_by("-started_at").first()


@pytest.mark.django_db
class TestFirstRun:
    def test_complete_read_lands_and_advances_the_watermark(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        router = Router()
        _collector(monkeypatch, router).run()
        assert set(QualysHost.objects.filter(subscription_key=KEY).values_list("host_id", flat=True)) == {"1001", "524323"}
        assert QualysDetection.objects.filter(subscription_key=KEY).count() == 5
        run = _run_row()
        assert (run.source, run.read_kind, run.page_count) == ("api", COMPLETE, 2)
        assert run.probe["detection_api_version"] == "6.0" and run.probe["limits"]["X-RateLimit-Remaining"] == "299"
        sub = QualysSubscription.objects.get(subscription_key=KEY)
        assert sub.watermark == run.started_at and sub.last_complete_read_at == run.read_at

    @pytest.mark.spec("req-qualys-states-7")
    def test_the_run_states_its_detection_listing_and_delegates_no_retirement(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        # Ruled Q59: the statement lets core's reconcile phase apply the run's edge-authority claims; naming no
        # containment edge, it derives no retirement candidate, so host withdrawal stays qualys's own.
        collector = _collector(monkeypatch, Router())
        collector.run()
        (surface,) = collector.ctx.surfaces
        assert (surface["relation"], surface["subject"], surface["edge_type"]) == ("subscription.host_detections", KEY, None)
        assert surface["enumeration_complete"] is True and surface["admitted"] is True and surface["filter"] is None
        assert surface["applied_batches"] and len(surface["applied_batches"]) == len(set(surface["applied_batches"]))
        assert surface["count_observed"] == 2 and "source_consistent" in surface["reasons"]
        # Core's own recorder accepts it as written, so the run task records the statement rather than logging a refusal.
        from tap_grid.batch import create_batch
        from tap_grid.completeness import record_completeness

        recorded = record_completeness(create_batch("lifecycle"), collector.ctx.surfaces, produced_batches=surface["applied_batches"])
        (stored,) = recorded["surfaces"]
        assert stored["applied"] is True and stored["edge_type"] is None

    def test_probe_first_then_pages_then_knowledge_base(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        router = Router()
        _collector(monkeypatch, router).run()
        kinds = []
        for request in router.seen:
            parts = urlsplit(request.url)
            query = parse_qs(parts.query)
            kinds.append(
                "probe" if query.get("truncation_limit") == ["1"]
                else "kb" if parts.path == KNOWLEDGEBASE_PATH
                else "tags" if parts.path == TAG_SEARCH_PATH
                else "page"
            )
        assert kinds == ["probe", "page", "page", "kb", "tags", "tags"]

    def test_every_request_is_an_allowlisted_get_with_all_statuses(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        router = Router()
        _collector(monkeypatch, router).run()
        for request in router.seen:
            if urlsplit(request.url).path == TAG_SEARCH_PATH:
                # The one POST read (req-qualys-transport-8): its body carries paging preferences and nothing else.
                assert request.method == "POST" and request.body.startswith(b"<ServiceRequest><preferences>")
                assert b"<filters>" not in request.body and "Cookie" not in request.headers
                continue
            assert request.method == "GET" and request.body is None and "Cookie" not in request.headers
            assert PASSWORD not in request.url
            query = parse_qs(urlsplit(request.url).query)
            if urlsplit(request.url).path == DETECTION_PATH:
                # Every detection page, the onward ones included: each is rebuilt from the run's own parameters.
                assert query["status"] == ["New,Active,Re-Opened,Fixed"]
                assert query["include_ignored"] == ["1"] and query["include_disabled"] == ["1"]

    def test_tag_scope_is_sent_and_recorded(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        secrets({"tag_ids": [7, 3]})
        router = Router()
        _collector(monkeypatch, router).run()
        for request in router.seen:
            if urlsplit(request.url).path == DETECTION_PATH:
                query = parse_qs(urlsplit(request.url).query)
                assert (query["use_tags"], query["tag_set_by"], query["tag_include_selector"], query["tag_set_include"]) == (["1"], ["id"], ["any"], ["3,7"])
        assert _run_row().applied_filter == {"tag_ids": [3, 7]}
        assert QualysSubscription.objects.get(subscription_key=KEY).standing_scope == {"tag_ids": [3, 7]}


@pytest.mark.django_db
class TestSecondRun:
    def test_window_from_the_watermark_less_the_overlap(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _collector(monkeypatch, Router()).run()
        watermark = QualysSubscription.objects.get(subscription_key=KEY).watermark
        router = Router()
        _collector(monkeypatch, router).run()
        sent = parse_qs(urlsplit(router.seen[1].url).query)["vm_processed_after"][0]
        assert sent == (watermark - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        run = _run_row()
        assert run.read_kind == WINDOW and run.window_start is not None and run.applied_filter["vm_processed_after"] == sent

    def test_a_week_after_the_last_complete_read_it_is_complete_again(self) -> None:
        now = datetime(2026, 11, 30, tzinfo=UTC)
        held = {"watermark": "2026-11-29T00:00:00+00:00", "last_complete_read_at": "2026-11-22T23:00:00+00:00", "standing_scope": {}}
        assert live.plan(held, {}, now, timedelta(days=7)).read_kind == COMPLETE
        held["last_complete_read_at"] = "2026-11-24T00:00:00+00:00"
        assert live.plan(held, {}, now, timedelta(days=7)).read_kind == WINDOW

    def test_a_changed_scope_is_complete_again(self) -> None:
        held = {"watermark": "2026-11-29T00:00:00+00:00", "last_complete_read_at": "2026-11-29T00:00:00+00:00", "standing_scope": {"tag_ids": [1]}}
        assert live.plan(held, {"tag_ids": [2]}, datetime(2026, 11, 30, tzinfo=UTC), timedelta(days=7)).read_kind == COMPLETE

    @pytest.mark.parametrize(("hours", "second"), [(0, COMPLETE), (168, WINDOW)])
    def test_the_configured_interval_decides_the_second_run(self, secrets, monkeypatch: pytest.MonkeyPatch, hours: int, second: str) -> None:
        # Two runs a moment apart: 0 makes every run complete; 168 reads only what changed (Q48e; qualys-tap#148).
        secrets(interval_hours=hours)
        _collector(monkeypatch, Router()).run()
        _collector(monkeypatch, Router()).run()
        kinds = list(QualysScanRun.objects.filter(subscription_key=KEY).order_by("started_at").values_list("read_kind", flat=True))
        assert kinds == [COMPLETE, second]


@pytest.mark.django_db
class TestWatermarkHeld:
    def test_a_failed_page_keeps_what_was_read_and_holds_the_watermark(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _collector(monkeypatch, Router(page2=(500, b"oops", {})))
        collector.run()
        assert "WALK_INCOMPLETE" in _codes(collector, "warn")
        assert QualysHost.objects.filter(subscription_key=KEY, host_id="1001").exists()
        assert QualysSubscription.objects.get(subscription_key=KEY).watermark is None
        run = _run_row()
        assert run.read_kind != COMPLETE and {"scope": "detection page 2", "reason": "not read: ReadFailed"} in run.scopes_not_read

    def test_a_window_run_whose_first_page_fails_holds_the_watermark(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        # No page read at all, so no next-page link to betray the gap: only the walk's own record holds the mark.
        _collector(monkeypatch, Router()).run()
        watermark = QualysSubscription.objects.get(subscription_key=KEY).watermark
        _collector(monkeypatch, Router(page1=(502, b"", {}))).run()
        assert _run_row().read_kind == WINDOW
        assert QualysSubscription.objects.get(subscription_key=KEY).watermark == watermark

    def test_a_walk_stopped_by_the_page_ceiling_holds_the_watermark(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(live, "MAX_DETECTION_PAGES", 1)
        _collector(monkeypatch, Router()).run()
        assert QualysSubscription.objects.get(subscription_key=KEY).watermark is None
        assert "TRUNCATED" in [w["code"] for w in _run_row().warnings]

    def test_an_unkeyable_detection_holds_the_watermark(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        bad = _fixture("hld-documented.xml").replace(b"<UNIQUE_VULN_ID>3978355</UNIQUE_VULN_ID>", b"<UNIQUE_VULN_ID>" + b"x" * 300 + b"</UNIQUE_VULN_ID>")
        _collector(monkeypatch, Router(page2=(200, bad, {}))).run()
        assert QualysSubscription.objects.get(subscription_key=KEY).watermark is None


def _sealed(collector: QualysCollector, *, raised: bool = False) -> Any:
    return seal(collector.ctx.report, raised=raised, raised_kind="QualysCollectorError" if raised else "")


@pytest.mark.django_db
class TestRunReport:
    """The one scope, the subscription, and the conclusion core seals from it (req-qualys-run-report)."""

    @pytest.mark.spec("req-qualys-run-report-1")
    def test_a_whole_read_ends_its_subscription_complete(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _collector(monkeypatch, Router())
        collector.run()
        sealed = _sealed(collector)
        assert sealed.valid and sealed.conclusion == "complete", sealed.notes
        assert sealed.report["scopes"] == [{"kind": "subscription", "key": KEY, "status": "complete"}]
        assert collector.ctx.report.summary.startswith("qualys:") and sealed.report["counts"]["component"]["hosts"] == 2

    @pytest.mark.spec("req-qualys-run-report-2")
    def test_a_walk_that_stopped_short_ends_it_partial(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _collector(monkeypatch, Router(page2=(500, b"oops", {})))
        collector.run()
        sealed = _sealed(collector)
        assert (sealed.conclusion, sealed.report["scopes"][0]["reason"]) == ("partial", "walk_incomplete")

    @pytest.mark.spec("req-qualys-run-report-2")
    def test_a_failed_probe_ends_it_failed(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _collector(monkeypatch, Router(probe=(401, b"<SIMPLE_RETURN/>", {})))
        with pytest.raises(QualysCollectorError):
            collector.run()
        sealed = _sealed(collector, raised=True)
        assert sealed.conclusion == "failed" and sealed.report["scopes"][0]["reason"] == "probe_failed"

    @pytest.mark.spec("req-qualys-run-report-2")
    def test_a_configuration_that_cannot_be_used_declares_no_scope_and_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _bare(runconfig.config(secret_ref=""))
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert collector.ctx.report.declared == "none" and _sealed(collector, raised=True).conclusion == "failed"


@pytest.mark.django_db
class TestProbe:
    @pytest.mark.parametrize("answer", [(401, b"<SIMPLE_RETURN/>", {}), (200, b"<SIMPLE_RETURN><RESPONSE><CODE>2000</CODE></RESPONSE></SIMPLE_RETURN>", {}), (400, b"bad scope", {})])
    def test_a_failed_probe_writes_nothing(self, secrets, monkeypatch: pytest.MonkeyPatch, answer) -> None:
        router = Router(probe=answer)
        collector = _collector(monkeypatch, router)
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert "PROBE_FAILED" in _codes(collector, "error") and len(router.seen) == 1
        assert not QualysSubscription.objects.exists() and not QualysScanRun.objects.exists()
        assert PASSWORD not in json.dumps([collector.ctx.report.entries(level) for level in ("info", "warn", "error")])

    def test_end_of_support_text_is_recorded(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        eos = _without_warning(_fixture("hld-ec2-assembled.xml")).replace(
            b"</RESPONSE>", b"<WARNING><CODE>1990</CODE><TEXT>API v6.0 reaches end of support on 2027-12-31.</TEXT></WARNING></RESPONSE>")
        _collector(monkeypatch, Router(probe=(200, eos, {}))).run()
        (warning,) = [w for w in _run_row().warnings if w["code"] == "API_VERSION_EOS"]
        assert "end of support" in warning["detail"]


@pytest.mark.django_db
class TestReviewRound1:
    def test_a_probe_timeout_fails_only_its_subscription(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        def slow(call, what):
            raise TimeoutError(f"{what} did not finish within its ceiling")

        monkeypatch.setattr(qualys_collector, "_bounded", slow)
        collector = _collector(monkeypatch, Router())
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert "PROBE_FAILED" in _codes(collector, "error") and not QualysScanRun.objects.exists()

    def test_a_failed_read_fails_the_run_and_leaks_nothing(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        def boom(client, *a, **k):
            raise RuntimeError("boom " + PASSWORD)

        monkeypatch.setattr(live, "read", boom)
        collector = _collector(monkeypatch, Router())
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert "SUBSCRIPTION_FAILED" in _codes(collector, "error")
        assert not QualysSubscription.objects.filter(subscription_key=KEY).exists()
        assert PASSWORD not in json.dumps([collector.ctx.report.entries(level) for level in ("info", "warn", "error")])

    def test_an_onward_link_with_no_id_min_stops_the_walk(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        page = _fixture("hld-ec2-assembled.xml").replace(b"&id_min=1002", b"&something=else")
        router = Router(page1=(200, page, {}))
        _collector(monkeypatch, router).run()
        assert not [r for r in router.seen if "something" in r.url]  # the link itself is never followed
        assert QualysSubscription.objects.get(subscription_key=KEY).watermark is None
        assert "TRUNCATED" in [w["code"] for w in _run_row().warnings]

    def test_the_probe_limits_are_kept_beside_the_last(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        probe = (200, _without_warning(_fixture("hld-ec2-assembled.xml")), {"X-RateLimit-Remaining": "300"})
        _collector(monkeypatch, Router(probe=probe)).run()
        recorded = _run_row().probe
        assert recorded["limits"]["X-RateLimit-Remaining"] == "300" and recorded["last_limits"]["X-RateLimit-Remaining"] == "299"

    def test_a_failed_complete_walk_records_no_complete_read(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _collector(monkeypatch, Router(page2=(500, b"", {}))).run()
        assert QualysSubscription.objects.get(subscription_key=KEY).last_complete_read_at is None


@pytest.mark.django_db
class TestKnowledgeBase:
    def test_a_cut_short_chunk_is_followed_to_its_end(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        asked: list[dict[str, list[str]]] = []
        body = _fixture("kb-documented.xml")
        cut = body.replace(b"</RESPONSE>", f"<WARNING><CODE>1980</CODE><TEXT>more</TEXT><URL><![CDATA[{HOST}{KNOWLEDGEBASE_PATH}?action=list&details=All&ids=38170]]></URL></WARNING></RESPONSE>".encode())

        def kb(query: dict[str, list[str]]) -> tuple[int, bytes, dict[str, str]]:
            asked.append(query)
            return 200, (cut if len(asked) == 1 else body), {}

        _collector(monkeypatch, Router(kb=kb)).run()
        # The cut page returned 6666666; the second request re-asks every other QID by id, not by Qualys's link.
        assert len(asked) == 2 and asked[1]["ids"] == ["11827,38170,45038,82054"] and "details" in asked[1]

    def test_a_cut_page_that_moves_nothing_forward_is_incomplete(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        from tap_plugin.qualys.models import QualysQid

        empty = (f"<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><DATETIME>2026-11-20T18:00:00Z</DATETIME><WARNING><CODE>1980</CODE><TEXT>more</TEXT>"
                 f"<URL><![CDATA[{HOST}{KNOWLEDGEBASE_PATH}?action=list&ids=1]]></URL></WARNING></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>").encode()
        asked: list[Any] = []
        _collector(monkeypatch, Router(kb=lambda q: (asked.append(q), (200, empty, {}))[1])).run()
        assert len(asked) == 1  # not asked again for the same page
        assert set(QualysQid.objects.filter(subscription_key=KEY).values_list("kb_returned", flat=True)) == {None}

    def test_a_failed_chunk_leaves_its_qids_unobserved_not_absent(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        from tap_plugin.qualys.models import QualysQid

        _collector(monkeypatch, Router(kb=lambda q: (503, b"", {}))).run()
        assert set(QualysQid.objects.filter(subscription_key=KEY).values_list("kb_returned", flat=True)) == {None}


@pytest.mark.django_db
class TestCredentials:
    @pytest.mark.spec("req-qualys-run-configuration-4")
    def test_an_envelope_not_loaded_fails_the_run_before_any_read(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        router = Router()
        monkeypatch.setattr(qualys_collector, "resolve_secret", lambda ref: (_ for _ in ()).throw(LookupError(PASSWORD)))
        collector = _collector(monkeypatch, router)
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert "NOT_CONFIGURED" in _codes(collector, "error") and not router.seen
        assert PASSWORD not in json.dumps([collector.ctx.report.entries(level) for level in ("info", "warn", "error")])

    @pytest.mark.spec("req-qualys-run-configuration-4")
    def test_a_configuration_with_no_secret_ref_fails_the_run(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        router = Router()
        monkeypatch.setattr(qualys_collector, "client_factory", lambda *a, **k: ReadOnlyClient(*a, adapter=router, **k))
        collector = _bare(runconfig.config(secret_ref=""))
        with pytest.raises(QualysCollectorError, match="names no secret_ref"):
            collector.run()
        assert not router.seen

    def test_a_refused_envelope_leaks_nothing_into_the_run(self, monkeypatch: pytest.MonkeyPatch) -> None:
        bad = {"api_host": "http://not-https.example", "username": "u" + PASSWORD, "password": PASSWORD, "ca_bundle": PASSWORD}
        runconfig.install(monkeypatch, bad)
        router = Router()
        collector = _collector(monkeypatch, router)
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert "NOT_CONFIGURED" in _codes(collector, "error") and not router.seen
        assert PASSWORD not in json.dumps([collector.ctx.report.entries(level) for level in ("info", "warn", "error")]) and PASSWORD not in collector.ctx.report.summary

    def test_an_envelope_of_another_kind_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        runconfig.install(monkeypatch, {"api_host": HOST, "username": "acme_ro", "password": PASSWORD}, kind="github_pat")
        collector = _collector(monkeypatch, Router())
        with pytest.raises(QualysCollectorError, match="kind is not"):
            collector.run()

    @pytest.mark.spec("req-qualys-run-configuration-4")
    def test_settings_the_schema_refuses_fail_the_run_before_any_read(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        router = Router()
        monkeypatch.setattr(qualys_collector, "client_factory", lambda *a, **k: ReadOnlyClient(*a, adapter=router, **k))
        settings = dict(runconfig.config().settings)
        del settings["networks"]  # a setting left out is never defaulted (explicit over silent)
        collector = _bare(runconfig.config(settings=settings))
        with pytest.raises(QualysCollectorError, match="settings do not match"):
            collector.run()
        assert "NOT_CONFIGURED" in _codes(collector, "error") and not router.seen

    def test_every_source_switched_off_is_refused(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        settings = dict(runconfig.config().settings)
        settings["sources"] = dict.fromkeys(settings["sources"], False)
        _collector(monkeypatch, Router())  # the transport seam, so nothing could reach a socket
        with pytest.raises(QualysCollectorError, match="nothing to read"):
            _bare(runconfig.config(settings=settings)).run()

    def test_a_probe_failure_records_no_response_text(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        odd = b"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><DATETIME>x</DATETIME><HOST_LIST><HOST><DETECTION_LIST><DETECTION><QID>1</QID><TYPE>" + PASSWORD.encode() + b"</TYPE></DETECTION></DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"
        collector = _collector(monkeypatch, Router(probe=(200, odd, {})))
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert PASSWORD not in json.dumps([collector.ctx.report.entries(level) for level in ("info", "warn", "error")])
        assert "not a detection document" in json.dumps([collector.ctx.report.entries(level) for level in ("info", "warn", "error")])

    def test_self_test_passes_a_usable_configuration(self, secrets) -> None:
        result = QualysCollector.self_test(runconfig.config())
        assert result.summary == "The configuration is usable."

    def test_self_test_refuses_an_envelope_not_loaded(self, secrets) -> None:
        result = QualysCollector.self_test(runconfig.config(secret_ref="qualys:missing"))
        assert result.summary == "The configuration cannot be used."
        assert PASSWORD not in json.dumps(result.to_dict() if hasattr(result, "to_dict") else str(result))


SUB_UUID = "f972e2cc-69d6-7ebd-80e6-7b9a931475d8"
POWERED_BY = f"Qualys:USPOD1:{SUB_UUID}:0a1b2c3d-0000-1111-2222-333344445555"


class PoweredBy(Router):
    """The Router, with Qualys's optional account header on every answer."""

    def __init__(self, value: str = POWERED_BY, **overrides: Any) -> None:
        super().__init__(**overrides)
        self.value = value

    def answer(self, request: requests.PreparedRequest) -> tuple[int, bytes, dict[str, str]]:
        status, body, headers = super().answer(request)
        return status, body, {**headers, "X-Powered-By": self.value}


def _recorded(monkeypatch: pytest.MonkeyPatch, vendor_id: str | None, *, acknowledged: bool = False) -> None:
    """What core's records say the instance ``acme-prod`` reported before: another configuration's latest run, or an
    acknowledgement (``manage.py acknowledge_instance_id``); None for nothing recorded (a first run)."""
    from tap_cares import instance_identity

    other = {} if vendor_id is None or acknowledged else {"another-configuration": ("acme-prod", vendor_id, datetime(2026, 12, 1, tzinfo=UTC))}
    monkeypatch.setattr(instance_identity, "_latest_per_configuration", lambda kind: other)
    ack = (vendor_id, datetime(2026, 12, 1, tzinfo=UTC)) if acknowledged and vendor_id is not None else None
    monkeypatch.setattr(instance_identity, "acknowledged", lambda kind, name: ack)


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-run-configuration-5")
class TestAccount:
    """req-qualys-run-configuration-5, req-qualys-account-token; owner rulings IR5, ID6 (tap req-tap-cares-secrets-instance)."""

    def test_the_reported_subscription_is_confirmed_before_any_batch(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _recorded(monkeypatch, None)
        collector = _collector(monkeypatch, PoweredBy())
        submitted: list[Any] = []
        real = collector.ctx.submit_grift
        monkeypatch.setattr(collector.ctx, "submit_grift", lambda doc: (submitted.append(collector.ctx.instance), real(doc))[1])
        collector.run()
        expected = ("qualys_api_credential", "acme-prod", f"powered_by:USPOD1:{SUB_UUID}")
        assert collector.ctx.instance == expected
        assert submitted and set(submitted) == {expected}
        # The id is the install's (ID6), confirmed through confirm_instance alone: no per-configuration account check.
        assert collector.ctx.account_identity is None
        assert "ACCOUNT_CONFIRMED" in _codes(collector, "info")
        assert QualysSubscription.objects.get(subscription_key=KEY).last_account == f"powered_by:USPOD1:{SUB_UUID}"

    @pytest.mark.parametrize("acknowledged", [False, True], ids=["another-configuration", "acknowledged"])
    def test_another_subscription_ends_the_run_misconfigured_before_any_write(self, secrets, monkeypatch: pytest.MonkeyPatch, acknowledged: bool) -> None:
        from tap_cares.instance_identity import InstanceIdMismatchError

        _recorded(monkeypatch, "powered_by:USPOD1:00000000-0000-0000-0000-000000000000", acknowledged=acknowledged)
        collector = _collector(monkeypatch, PoweredBy())
        with pytest.raises(InstanceIdMismatchError, match="instance_id_mismatch"):
            collector.run()
        assert not QualysScanRun.objects.exists()

    def test_no_header_reads_on_and_says_the_account_is_unconfirmed(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _collector(monkeypatch, Router())
        collector.run()
        assert "ACCOUNT_UNCONFIRMED" in _codes(collector, "warn") and collector.ctx.account_identity is None
        assert QualysScanRun.objects.filter(subscription_key=KEY).exists()

    def test_a_header_of_another_shape_is_not_an_identity(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _collector(monkeypatch, PoweredBy("PHP/8.3"))
        collector.run()
        assert "ACCOUNT_UNCONFIRMED" in _codes(collector, "warn")

    def test_a_powered_by_configuration_never_logs_in_at_the_gateway(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(qualys_collector, "gateway_factory", _refuse_gateway)
        collector = _collector(monkeypatch, PoweredBy())
        collector.run()
        assert "ACCOUNT_CONFIRMED" in _codes(collector, "info")


CUSTOMER = "4d1f0c5e-7a2b-4c3d-9e8f-0a1b2c3d4e5f"


def _jwt(claims: dict[str, Any]) -> bytes:
    def part(value: Any) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'RS256'})}.{part(claims)}.c2ln".encode()


TOKEN = _jwt({"customerUuid": CUSTOMER, "customerIntId": 4242, "userName": "acme_ro"})


class Gateway(PoweredBy):
    """The Router with the header, plus the gateway login, answered from ``gateway`` (status, body)."""

    def __init__(self, gateway: tuple[int, bytes] = (200, TOKEN), **overrides: Any) -> None:
        super().__init__(**overrides)
        self.gateway = gateway

    def answer(self, request: requests.PreparedRequest) -> tuple[int, bytes, dict[str, str]]:
        if (request.url or "").startswith(runconfig.GATEWAY):
            return (*self.gateway, {}) if urlsplit(request.url).path == GATEWAY_AUTH_PATH else (404, b"", {})
        return super().answer(request)


def _refuse_gateway(*a: Any, **k: Any) -> Any:
    raise AssertionError("this configuration must not log in at the gateway")


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-account-token-2")
class TestAccountFromTheGatewayToken:
    """req-qualys-account-token: the account a gateway login's token names, for a gateway_token configuration."""

    @pytest.fixture
    def gateway_config(self, monkeypatch: pytest.MonkeyPatch) -> None:
        runconfig.install(monkeypatch, {"api_host": HOST, "username": "acme_ro", "password": PASSWORD, "account_source": "gateway_token"})

    def _collector(self, monkeypatch: pytest.MonkeyPatch, router: Gateway) -> QualysCollector:
        monkeypatch.setattr(qualys_collector, "gateway_factory", lambda *a, **k: gateway_token_claims(*a, adapter=router, **k))
        return _collector(monkeypatch, router)

    def test_the_token_customer_is_confirmed_before_any_batch(self, gateway_config, monkeypatch: pytest.MonkeyPatch) -> None:
        _recorded(monkeypatch, None)
        router = Gateway()
        collector = self._collector(monkeypatch, router)
        submitted: list[Any] = []
        real = collector.ctx.submit_grift
        monkeypatch.setattr(collector.ctx, "submit_grift", lambda doc: (submitted.append(collector.ctx.instance), real(doc))[1])
        collector.run()
        expected = ("qualys_api_credential", "acme-prod", f"gateway_token:{CUSTOMER}")
        assert collector.ctx.instance == expected
        assert submitted and set(submitted) == {expected}
        # The header is there too, and is not consulted: the source is the configuration's, never a precedence.
        assert "ACCOUNT_CONFIRMED" in _codes(collector, "info")
        (login,) = [r for r in router.seen if (r.url or "").startswith(runconfig.GATEWAY)]
        assert login.method == "POST" and "Authorization" not in login.headers
        check_gateway_auth(login.url or "", login.body, runconfig.GATEWAY)

    def test_another_customer_ends_the_run_misconfigured_before_any_write(self, gateway_config, monkeypatch: pytest.MonkeyPatch) -> None:
        from tap_cares.instance_identity import InstanceIdMismatchError

        _recorded(monkeypatch, "gateway_token:00000000-0000-0000-0000-000000000000")
        with pytest.raises(InstanceIdMismatchError):
            self._collector(monkeypatch, Gateway()).run()
        assert not QualysScanRun.objects.exists()

    def test_a_header_identity_from_before_is_another_account(self, gateway_config, monkeypatch: pytest.MonkeyPatch) -> None:
        # A source prefix keeps the two from ever comparing as one: switching source changes the recorded id, so it is
        # refused like any other change until an operator acknowledges it (ID6).
        from tap_cares.instance_identity import InstanceIdMismatchError

        _recorded(monkeypatch, f"powered_by:USPOD1:{SUB_UUID}")
        with pytest.raises(InstanceIdMismatchError):
            self._collector(monkeypatch, Gateway()).run()

    @pytest.mark.spec("req-qualys-account-token-4")
    @pytest.mark.parametrize(
        "answer",
        [(200, _jwt({"sub": CUSTOMER})), (200, _jwt({"customerUuid": "not a uuid"})), (401, b'{"message": "bad credentials"}'),
         (302, b""), (200, b"<html>not a token</html>"), (200, b"a.b")],
    )
    def test_no_customer_reads_on_unconfirmed_and_leaks_nothing(self, gateway_config, monkeypatch: pytest.MonkeyPatch, answer: tuple[int, bytes]) -> None:
        collector = self._collector(monkeypatch, Gateway(answer))
        collector.run()
        assert "ACCOUNT_UNCONFIRMED" in _codes(collector, "warn") and collector.ctx.account_identity is None
        assert QualysScanRun.objects.filter(subscription_key=KEY).exists()
        recorded = json.dumps([collector.ctx.report.entries(level) for level in ("info", "warn", "error")], default=str)
        assert CUSTOMER not in recorded and PASSWORD not in recorded and TOKEN.decode() not in recorded

    @pytest.mark.spec("req-qualys-account-token-4")
    def test_an_unconfirmed_token_names_its_claims_and_not_their_values(self, gateway_config, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = self._collector(monkeypatch, Gateway((200, _jwt({"sub": CUSTOMER, "userName": "acme_ro"}))))
        collector.run()
        (warn,) = [e for e in collector.ctx.report.entries("warn") if e.get("message_code") == "ACCOUNT_UNCONFIRMED"]
        assert warn["message_data"]["claims"] == ["sub", "userName"]
        assert CUSTOMER not in json.dumps(warn) and "acme_ro" not in json.dumps(warn)

    def test_the_login_is_sent_once_and_never_retried(self, gateway_config, monkeypatch: pytest.MonkeyPatch) -> None:
        router = Gateway((503, b""))
        self._collector(monkeypatch, router).run()
        assert len([r for r in router.seen if (r.url or "").startswith(runconfig.GATEWAY)]) == 1


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-account-token-3")
def test_a_configuration_without_an_account_check_says_so_and_sends_no_login(monkeypatch: pytest.MonkeyPatch) -> None:
    runconfig.install(monkeypatch, {"api_host": HOST, "username": "acme_ro", "password": PASSWORD, "account_source": "none"})
    monkeypatch.setattr(qualys_collector, "gateway_factory", _refuse_gateway)
    collector = _collector(monkeypatch, PoweredBy())
    collector.run()
    assert "ACCOUNT_NOT_CHECKED" in _codes(collector, "info") and collector.ctx.account_identity is None
    assert "ACCOUNT_UNCONFIRMED" not in _codes(collector, "warn")


@pytest.mark.spec("req-qualys-run-configuration-1")
def test_the_declaration_is_what_registration_accepts() -> None:
    from tap_cares.run_configuration import check_declaration

    declaration = check_declaration(QualysCollector)
    assert declaration.configurable and declaration.schema_version == 5
    assert declaration.overlap_within_configuration is False and declaration.overlap_across_configurations is True
    assert set(declaration.secret_kinds) == {"qualys_api_credential"}


@pytest.mark.spec("req-qualys-run-configuration-6")
def test_the_example_settings_validate() -> None:
    import jsonschema

    from tap_plugin.qualys.credential import SETTINGS_SCHEMA_PATH, settings_schema

    example = json.loads((SETTINGS_SCHEMA_PATH.parent / "examples" / "qualys-example.settings.json").read_text())
    jsonschema.validate(example, settings_schema())


@pytest.mark.django_db
def test_a_live_run_lands_what_qualys_load_lands_for_the_same_pages(secrets, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The live path and the file path are one decomposition: the same pages give the same graph."""
    from django.core.management import call_command

    from tap_grid.models import Edge, Entity
    from tap_plugin.qualys.tests.test_qualys_load import make_archive

    def snapshot(label: str) -> tuple[Any, ...]:
        key = subscription_key(label)
        hosts = sorted(QualysHost.objects.filter(subscription_key=key).values_list("host_id", "state"))
        detections = sorted(QualysDetection.objects.filter(subscription_key=key).values_list("host_id", "qid", "unique_vuln_id", "state", "parse_state"))
        ids = set(QualysHost.objects.filter(subscription_key=key).values_list("entity_id", flat=True)) | set(
            QualysDetection.objects.filter(subscription_key=key).values_list("entity_id", flat=True))
        touching = sorted(Edge.objects.filter(from_entity_id__in=ids).values_list("edge_type", flat=True))
        return hosts, detections, touching

    _collector(monkeypatch, Router()).run()
    live_graph = snapshot("acme-prod")
    before = Entity.objects.count()
    archive = make_archive(tmp_path, pages=[_fixture("hld-ec2-assembled.xml"), _fixture("hld-documented.xml")])
    call_command("qualys_load", str(archive), instance_name="acme-file", stdout=io.StringIO())
    assert Entity.objects.count() > before
    assert snapshot("acme-file") == live_graph


class Breaking(Router):
    """A Router whose chosen request raises a network error instead of answering, as a reset or timeout would."""

    def __init__(self, where: str, error: Exception, **overrides: Any) -> None:
        super().__init__(**overrides)
        self.where, self.error = where, error

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        parts = urlsplit(request.url)
        query = parse_qs(parts.query)
        hit = {
            "probe": parts.path == DETECTION_PATH and query.get("truncation_limit") == ["1"],
            "page2": parts.path == DETECTION_PATH and "id_min" in query,
            "kb": parts.path == KNOWLEDGEBASE_PATH,
        }[self.where]
        if hit:
            self.seen.append(request)
            raise self.error
        return super().send(request, **kwargs)


@pytest.mark.django_db
class TestNetworkErrorsKeepWhatWasRead:
    """unified-systems-com/qualys-tap#46: a network error is a failed page, not a failed subscription."""

    @pytest.mark.parametrize("error", [requests.ConnectionError("reset"), requests.ReadTimeout("slow"), requests.exceptions.ChunkedEncodingError("cut")])
    def test_a_network_error_mid_walk_keeps_the_pages_read(self, secrets, monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
        collector = _collector(monkeypatch, Breaking("page2", error))
        collector.run()
        assert "SUBSCRIPTION_FAILED" not in _codes(collector, "error")
        assert "WALK_INCOMPLETE" in _codes(collector, "warn")
        assert QualysHost.objects.filter(subscription_key=KEY, host_id="1001").exists()
        assert QualysSubscription.objects.get(subscription_key=KEY).watermark is None
        assert {"scope": "detection page 2", "reason": f"not read: {type(error).__name__}"} in _run_row().scopes_not_read

    def test_a_network_error_in_the_knowledge_base_leaves_qids_unobserved(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        from tap_plugin.qualys.models import QualysQid

        collector = _collector(monkeypatch, Breaking("kb", requests.ConnectionError("reset")))
        collector.run()
        assert "SUBSCRIPTION_FAILED" not in _codes(collector, "error")
        assert set(QualysQid.objects.filter(subscription_key=KEY).values_list("kb_returned", flat=True)) == {None}

    def test_a_network_error_on_the_probe_is_a_failed_probe(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _collector(monkeypatch, Breaking("probe", requests.ConnectionError("reset by 203.0.113.9")))
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert "PROBE_FAILED" in _codes(collector, "error") and "SUBSCRIPTION_FAILED" not in _codes(collector, "error")
        assert "203.0.113.9" not in json.dumps([collector.ctx.report.entries(level) for level in ("info", "warn", "error")])  # a fixed message, never the exception's text
        assert not QualysScanRun.objects.exists()


@pytest.mark.django_db
class TestQdsAsReturned:
    """unified-systems-com/qualys-tap#50 (the factors are asked for) and #51 (the severity attribute is kept)."""

    def test_every_detection_read_asks_for_the_factors(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        router = Router()
        _collector(monkeypatch, router).run()
        detection_reads = [r for r in router.seen if urlsplit(r.url).path == DETECTION_PATH]
        assert len(detection_reads) >= 3  # probe, page 1, page 2
        assert all(parse_qs(urlsplit(r.url).query).get("show_qds_factors") == ["1"] for r in detection_reads)

    def test_the_qds_severity_is_stored_beside_the_score(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _collector(monkeypatch, Router()).run()
        row = QualysDetection.objects.get(subscription_key=KEY, host_id="1001", qid="6666666", unique_vuln_id="7000001")
        assert (row.qds, row.qds_severity) == ("57", "MEDIUM")
        assert row.qds_factors
        absent = QualysDetection.objects.filter(subscription_key=KEY, qds__isnull=True)
        assert absent.exists() and not absent.exclude(qds_severity__isnull=True).exists()  # no QDS, no severity: null


@pytest.mark.django_db
class TestEmptyBodyIsMissingEvidence:
    """unified-systems-com/qualys-tap#52 (Q30a): a 200 with no body withdraws nothing and moves nothing."""

    def test_an_empty_only_page_on_a_complete_read_withdraws_nothing(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        # The dangerous case: a single empty first page with no next link. Read as "no hosts", it would pass
        # every completeness check (one page, no onward link, no chain to break) and withdraw every host.
        _collector(monkeypatch, Router()).run()
        hosts = set(QualysHost.objects.filter(subscription_key=KEY, state="current").values_list("host_id", flat=True))
        watermark = QualysSubscription.objects.get(subscription_key=KEY).watermark
        secrets(interval_hours=0)  # a complete read: the one that may withdraw
        _collector(monkeypatch, Router(page1=(200, b"", {}))).run()
        assert hosts and set(QualysHost.objects.filter(subscription_key=KEY, state="current").values_list("host_id", flat=True)) == hosts
        assert QualysSubscription.objects.get(subscription_key=KEY).watermark == watermark
        assert {"scope": "detection page 1", "reason": "not read: EmptyBody"} in _run_row().scopes_not_read

    def test_an_empty_probe_is_a_failed_probe(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        collector = _collector(monkeypatch, Router(probe=(200, b"", {})))
        with pytest.raises(QualysCollectorError):
            collector.run()
        assert any("empty" in e.get("message", "") for e in collector.ctx.report.entries("error"))
        assert not QualysScanRun.objects.exists()
