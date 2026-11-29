"""The scope's two filters: scan age and excluded tags (req-qualys-scope-filters)."""

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from tap_plugin.qualys import credential as cred
from tap_plugin.qualys import live, observe
from tap_plugin.qualys.client import Exchange, TransportRefused, check_url
from tap_plugin.qualys.decompose import COMPLETE, WINDOW, Run, decompose
from tap_plugin.qualys.tests.test_qualys_decompose import HOST as FILE_HOST
from tap_plugin.qualys.tests.test_qualys_decompose import KEY, FakeGrid, _complete_pages, _kb, _nodes

HOST = "https://qualysapi.qg2.apps.qualys.com"
NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)


def _settings(scope: dict[str, Any]) -> dict[str, Any]:
    return {
        "subscription": "acme-prod",
        "scope": scope,
        "sources": {"detections": True, "knowledgebase": True, "tags": True, "host_assets": False},
        "integrations": {"aws": False},
        "networks": {"mode": "none"},
        "account": {"source": "none"},
    }


def _tags(**kw: Any) -> dict[str, Any]:
    return {"by": "tags", "tag_ids": [7, 3], "exclude_tag_ids": [], "max_days_since_last_vm_scan": None, **kw}


def _query(url: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(url).query)


@pytest.mark.spec("req-qualys-scope-filters-1")
class TestBothDeclared:
    @pytest.mark.parametrize(
        "scope",
        [
            {"by": "all"},
            {"by": "asset_groups", "asset_group_ids": [4]},
            {"by": "tags", "tag_ids": [3], "exclude_tag_ids": []},
            {"by": "tags", "tag_ids": [3], "max_days_since_last_vm_scan": None},
            {"by": "all", "max_days_since_last_vm_scan": 0},
            {"by": "all", "max_days_since_last_vm_scan": "30"},
        ],
    )
    def test_a_scope_missing_a_filter_or_with_a_bad_age_is_refused(self, scope: dict[str, Any]) -> None:
        with pytest.raises(cred.SettingsError, match="settings do not match"):
            cred.subscription_from_settings(_settings(scope), HOST)

    def test_both_are_carried_on_the_standing_scope(self) -> None:
        sub = cred.subscription_from_settings(_settings(_tags(exclude_tag_ids=[9, 5], max_days_since_last_vm_scan=30)), HOST)
        assert sub.standing_scope == {"tag_ids": [3, 7], "exclude_tag_ids": [5, 9], "max_days_since_last_vm_scan": 30}

    def test_an_age_works_with_every_scope(self) -> None:
        for scope, kind in (({"by": "all"}, None), ({"by": "asset_groups", "asset_group_ids": [4]}, "asset_group_ids")):
            standing = cred.subscription_from_settings(_settings({**scope, "max_days_since_last_vm_scan": 14}), HOST).standing_scope
            assert standing["max_days_since_last_vm_scan"] == 14 and (kind is None or kind in standing)


@pytest.mark.spec("req-qualys-scope-filters-2")
class TestExclusionNeedsTags:
    @pytest.mark.parametrize("scope", [{"by": "all"}, {"by": "asset_groups", "asset_group_ids": [4]}])
    def test_exclusion_without_a_tag_scope_is_refused_with_the_reason(self, scope: dict[str, Any]) -> None:
        with pytest.raises(cred.SettingsError, match="needs scope by tags"):
            cred.subscription_from_settings(_settings({**scope, "exclude_tag_ids": [], "max_days_since_last_vm_scan": None}), HOST)

    def test_a_tag_both_included_and_excluded_is_refused(self) -> None:
        with pytest.raises(cred.SettingsError, match="also includes"):
            cred.subscription_from_settings(_settings(_tags(exclude_tag_ids=[3])), HOST)

    def test_the_url_builder_refuses_exclusion_without_inclusion(self) -> None:
        with pytest.raises(ValueError, match="need included tags"):
            live.scope_params({"exclude_tag_ids": [5]})


@pytest.mark.spec("req-qualys-scope-filters-3")
class TestSentAsQualysParameters:
    def test_both_filters_go_on_the_detection_read_and_the_transport_admits_them(self) -> None:
        url = live.detection_url(HOST, {"tag_ids": [3], "exclude_tag_ids": [5, 9], "max_days_since_last_vm_scan": 30}, None)
        query = _query(url)
        assert query["tag_exclude_selector"] == ["any"] and query["tag_set_exclude"] == ["5,9"]
        assert query["max_days_since_last_vm_scan"] == ["30"] and query["tag_set_include"] == ["3"]
        check_url(url, HOST)

    def test_neither_is_sent_when_it_does_not_filter(self) -> None:
        standing = cred.subscription_from_settings(_settings(_tags()), HOST).standing_scope
        query = _query(live.detection_url(HOST, standing, None))
        assert not {"tag_exclude_selector", "tag_set_exclude", "max_days_since_last_vm_scan"} & set(query)

    def test_the_age_rides_with_a_window_read(self) -> None:
        query = _query(live.detection_url(HOST, {"max_days_since_last_vm_scan": 7}, NOW))
        assert query["max_days_since_last_vm_scan"] == ["7"] and "vm_processed_after" in query

    @pytest.mark.parametrize(("name", "value"), [("tag_exclude_selector", "all"), ("tag_set_exclude", "5;9"), ("max_days_since_last_vm_scan", "-1")])
    def test_another_shape_is_refused_before_it_is_sent(self, name: str, value: str) -> None:
        with pytest.raises(TransportRefused):
            check_url(f"{HOST}{live.DETECTION_PATH}?action=list&{name}={value}", HOST)


@pytest.mark.spec("req-qualys-scope-filters-4")
class TestRecordedOnlyWhenFiltering:
    HELD = {"watermark": "2026-11-29T00:00:00+00:00", "last_complete_read_at": "2026-11-28T00:00:00+00:00", "standing_scope": {"tag_ids": [3, 7]}}

    def test_a_subscription_recorded_before_the_filters_plans_a_window(self) -> None:
        standing = cred.subscription_from_settings(_settings(_tags()), HOST).standing_scope
        assert live.plan(self.HELD, standing, NOW).read_kind == WINDOW

    @pytest.mark.parametrize("change", [{"max_days_since_last_vm_scan": 30}, {"exclude_tag_ids": [5]}])
    def test_declaring_a_filter_is_a_scope_change(self, change: dict[str, Any]) -> None:
        standing = cred.subscription_from_settings(_settings(_tags(**change)), HOST).standing_scope
        assert live.plan(self.HELD, standing, NOW).read_kind == COMPLETE

    def test_changing_the_age_is_a_scope_change(self) -> None:
        held = {**self.HELD, "standing_scope": {"tag_ids": [3, 7], "max_days_since_last_vm_scan": 30}}
        standing = cred.subscription_from_settings(_settings(_tags(max_days_since_last_vm_scan=60)), HOST).standing_scope
        assert live.plan(held, standing, NOW).read_kind == COMPLETE


@pytest.mark.spec("req-qualys-scope-filters-5")
class TestAgedOutHostWithdrawn:
    STORED = {"subscription_key": KEY, "host_id": "2002", "ip": "10.0.9.9", "dns": None, "state": "current", "os": "Amazon Linux 2"}
    SCOPE = {"tag_ids": [3], "max_days_since_last_vm_scan": 30}

    def _run(self) -> Run:
        # A live read records the standing scope it sent as its applied filter (live.read).
        return Run(api_host=FILE_HOST, label="acme", source="live", read_kind=COMPLETE, started_at=NOW, read_at=NOW,
                   applied_filter=dict(self.SCOPE), standing_scope=dict(self.SCOPE))

    def test_a_complete_read_under_the_age_withdraws_a_host_it_no_longer_returns(self) -> None:
        grid = FakeGrid(hosts={"2002": dict(self.STORED)}, sub={"standing_scope": dict(self.SCOPE)})
        result = decompose(self._run(), _complete_pages(), _kb(), grid)
        (withdrawn,) = [h for h in _nodes(result, "qualys__qualys_host") if h["host_id"] == "2002"]
        assert withdrawn["state"] == "withdrawn"
        assert not [d for d in _nodes(result, "qualys__qualys_detection") if d["host_id"] == "2002"]

    def test_the_first_read_under_a_new_age_withdraws_nothing(self) -> None:
        grid = FakeGrid(hosts={"2002": dict(self.STORED)}, sub={"standing_scope": {"tag_ids": [3]}})
        result = decompose(self._run(), _complete_pages(), _kb(), grid)
        assert not [h for h in _nodes(result, "qualys__qualys_host") if h["host_id"] == "2002"]


def _exchange(url: str, status: int) -> tuple[str, Exchange]:
    return ("probe", Exchange(url=url, status=status, response_headers={}, request_header_names=[], body=b""))


@pytest.mark.spec("req-qualys-scope-filters-6")
class TestAcceptanceObserved:
    FILTERED = live.detection_url(HOST, {"tag_ids": [3], "exclude_tag_ids": [5], "max_days_since_last_vm_scan": 30}, None, limit=1)
    AGED = live.detection_url(HOST, {"max_days_since_last_vm_scan": 30}, None, limit=1)

    def _check(self, *exchanges: tuple[str, Exchange]) -> tuple[str, str]:
        return observe.check_scope_filters_accepted(observe.Observation(), SimpleNamespace(exchanges=list(exchanges)))  # type: ignore[arg-type]

    def test_http_200_settles_each_filter_sent(self) -> None:
        assert self._check(_exchange(self.FILTERED, 200)) == (observe.SETTLED, "HTTP 200 with max_days_since_last_vm_scan, tag_set_exclude")

    def test_an_untried_filter_is_named(self) -> None:
        outcome, detail = self._check(_exchange(self.AGED, 200))
        assert outcome == observe.SETTLED and "tag_set_exclude not sent" in detail

    def test_http_400_contradicts(self) -> None:
        assert self._check(_exchange(self.FILTERED, 400))[0] == observe.CONTRADICTED

    def test_no_filter_sent_or_another_failure_is_not_reached(self) -> None:
        assert self._check(_exchange(live.detection_url(HOST, {}, None, limit=1), 200))[0] == observe.NOT_REACHED
        assert self._check(_exchange(self.FILTERED, 401))[0] == observe.NOT_REACHED

    def test_the_command_refuses_exclusion_without_tags(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit):
            observe.main(["--key", "acme", "--unscoped", "--exclude-tag-ids", "5"])
        assert "needs --tag-ids" in capsys.readouterr().err

    def test_the_ledger_and_the_checks_name_the_entry(self) -> None:
        assert "scope-filters-accepted" in observe.CHECKS
