"""Leaving the open set without a fix, where the run configuration opts in (qualys-tap#147, #150).

``absence_retires`` (George, Q48a-d) makes Qualys canonical: after a fully complete read, an open detection the read
did not return is withdrawn, and so are its neutral findings, never resolved. ``ignored_leaves_open_set`` (Q47c, Q50)
withdraws a detection Qualys reports ignored or disabled. Each run here goes through the real GRIFT importer, batch by
batch as a live run writes it, and reads back through the models.

The assembled page's host 1001 carries 6666666 (Active), 38170 (Fixed), 11827 (Re-Opened, IS_IGNORED 1) and 45038
(Active). The knowledge base built here has 6666666 name CVE-1 and 11827 name CVE-2.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from tap_plugin.qualys import live, neutral
from tap_plugin.qualys.decompose import COMPLETE, WINDOW, Result, Run, decompose, documents
from tap_plugin.qualys.identity import subscription_key
from tap_plugin.qualys.models import QualysDetection, QualysHost, QualysSubscription
from tap_plugin.qualys.parse import parse_detection_page
from tap_plugin.qualys.store import GridStore
from tap_plugin.qualys.tests.test_qualys_neutral import FIXTURES, _body, _kb, _vuln

from tap_grid.grift.importer import grift_import
from tap_grid.registry import get_model_class

KEY = subscription_key("acme")
HOST = "https://qualysapi.qg2.apps.qualys.com"
_KB = _kb(_vuln("6666666", "CVE-1"), _vuln("38170"), _vuln("11827", "CVE-2"), _vuln("45038"))
_REOPENED_11827 = b"<DETECTION>\n<UNIQUE_VULN_ID>7000003</UNIQUE_VULN_ID>"


def _without_11827() -> bytes:
    body = _body()
    start = body.index(_REOPENED_11827)
    end = body.index(b"</DETECTION>", start) + len(b"</DETECTION>\n")
    return body[:start] + body[end:]


def _load(body: bytes, hour: int, *, kind: str = COMPLETE, absence: bool = False, ignored: bool = False) -> tuple[Run, Result]:
    at = datetime(2026, 12, 11, hour, tzinfo=UTC)
    run = Run(api_host=HOST, instance_name="acme", source="file", read_kind=kind, started_at=at, read_at=at, applied_filter={},
              absence_retires=absence, ignored_leaves_open_set=ignored)
    result = decompose(run, [parse_detection_page(body)], _KB, GridStore())
    for doc in documents(result, run):
        imported = grift_import(doc)
        assert not imported.errors, imported.errors
    return run, result


def _detection(qid: str) -> Any:
    return QualysDetection.objects.get(subscription_key=KEY, host_id="1001", qid=qid)


def _finding(cve: str) -> str:
    return get_model_class(neutral.FINDING_TYPE).objects.get(**neutral.finding_key(KEY, "1001", cve)).status


@pytest.mark.django_db
class TestAbsentDetection:
    @pytest.mark.spec("req-qualys-states-10")
    def test_a_detection_a_complete_read_no_longer_returns_is_withdrawn_with_its_finding(self) -> None:
        _load(_body(), 18)
        assert (_detection("11827").state, _finding("CVE-2")) == ("open", "open")
        second, _ = _load(_without_11827(), 19, absence=True)
        gone = _detection("11827")
        assert (gone.state, gone.withdrawal_reason, gone.withdrawn_in_run) == ("withdrawn", "absent from a complete read", second.run_id)
        assert gone.resolution_source is None and (gone.severity, gone.is_ignored) == ("4", "1")  # rewritten whole, not cleared
        assert _finding("CVE-2") == "withdrawn"
        assert (_detection("6666666").state, _finding("CVE-1")) == ("open", "open")  # still returned, untouched

    def test_without_the_opt_in_absence_changes_nothing(self) -> None:
        # req-qualys-states-3 stands for every configuration that does not opt in.
        _load(_body(), 18)
        _load(_without_11827(), 19)
        assert (_detection("11827").state, _finding("CVE-2")) == ("open", "open")

    def test_a_window_read_withdraws_nothing_even_opted_in(self) -> None:
        _load(_body(), 18)
        _load(_without_11827(), 19, kind=WINDOW, absence=True)
        assert _detection("11827").state == "open"

    def test_a_resolved_detection_is_left_resolved(self) -> None:
        # 38170 was Fixed; a complete read that no longer returns it changes nothing (only open ones are withdrawn).
        body = _body()
        start = body.index(b"<DETECTION>\n<UNIQUE_VULN_ID>7000002</UNIQUE_VULN_ID>")
        end = body.index(b"</DETECTION>", start) + len(b"</DETECTION>\n")
        _load(body, 18)
        _load(body[:start] + body[end:], 19, absence=True)
        assert (_detection("38170").state, _detection("38170").withdrawal_reason) == ("resolved", None)


@pytest.mark.django_db
class TestAbsentHost:
    @pytest.mark.spec("req-qualys-states-10")
    def test_a_host_absent_from_a_complete_read_withdraws_its_open_detections_and_findings(self) -> None:
        _load(_body(), 18)
        second, result = _load((FIXTURES / "hld-documented.xml").read_bytes(), 19, absence=True)
        assert QualysHost.objects.get(subscription_key=KEY, host_id="1001").state == "withdrawn"
        states = {d.qid: (d.state, d.withdrawal_reason) for d in QualysDetection.objects.filter(subscription_key=KEY, host_id="1001")}
        assert states == {
            "6666666": ("withdrawn", "host absent from a complete read"),
            "11827": ("withdrawn", "host absent from a complete read"),
            "45038": ("withdrawn", "host absent from a complete read"),
            "38170": ("resolved", None),
        }
        assert (_finding("CVE-1"), _finding("CVE-2")) == ("withdrawn", "withdrawn")
        assert result.counters["detections_withdrawn_host_absent"] == 3

    @pytest.mark.spec("req-qualys-states-12")
    def test_a_returning_host_reopens_what_it_returns_and_makes_the_next_read_complete(self) -> None:
        # Three runs: present, absent from a complete read, back in a window read with one detection.
        _load(_body(), 18)
        _load((FIXTURES / "hld-documented.xml").read_bytes(), 19, absence=True)
        assert QualysSubscription.objects.get(subscription_key=KEY).complete_read_due is None
        _, third = _load(_body(), 20, kind=WINDOW, absence=True)
        assert QualysHost.objects.get(subscription_key=KEY, host_id="1001").state == "current"
        assert (_detection("6666666").state, _finding("CVE-1")) == ("open", "open")
        held = QualysSubscription.objects.get(subscription_key=KEY)
        assert held.complete_read_due is True and third.counters["hosts_returning"] == 1
        # A file run moves no watermark, so the plan is shown on a live subscription's shape: due wins over the interval.
        payload = {"watermark": "2026-12-11T20:00:00+00:00", "last_complete_read_at": "2026-12-11T19:00:00+00:00", "standing_scope": {}}
        now = datetime(2026, 12, 11, 21, tzinfo=UTC)
        assert live.plan(payload, {}, now, timedelta(days=7)).read_kind == WINDOW
        assert live.plan({**payload, "complete_read_due": True}, {}, now, timedelta(days=7)).read_kind == COMPLETE
        # The forced complete read clears it.
        _load(_body(), 21, absence=True)
        assert QualysSubscription.objects.get(subscription_key=KEY).complete_read_due is None

    @pytest.mark.spec("req-qualys-states-12")
    def test_a_complete_read_clears_the_due_read_after_absence_is_switched_off(self) -> None:
        # An operator opts out while a returning host has made a complete read due: that read still clears it.
        _load(_body(), 18)
        _load((FIXTURES / "hld-documented.xml").read_bytes(), 19, absence=True)
        _load(_body(), 20, kind=WINDOW, absence=True)
        assert QualysSubscription.objects.get(subscription_key=KEY).complete_read_due is True
        _load(_body(), 21)
        assert QualysSubscription.objects.get(subscription_key=KEY).complete_read_due is None


@pytest.mark.django_db
class TestIgnored:
    @pytest.mark.spec("req-qualys-states-11")
    def test_an_ignored_detection_leaves_the_open_set_and_comes_back_when_unignored(self) -> None:
        # Three runs: open (ignored in Qualys, but the configuration has not opted in), the operator opts in, then
        # Qualys reports it un-ignored. A finding is never created withdrawn: one first seen ignored is not written.
        _load(_body(), 18)
        assert _finding("CVE-2") == "open"
        second, _ = _load(_body(), 19, ignored=True)
        ignored = _detection("11827")
        assert (ignored.state, ignored.withdrawal_reason, ignored.withdrawn_in_run) == ("withdrawn", "ignored in Qualys", second.run_id)
        assert _finding("CVE-2") == "withdrawn"
        unignored = _body().replace(b"<IS_IGNORED>1</IS_IGNORED>", b"<IS_IGNORED>0</IS_IGNORED>")
        _load(unignored, 20, ignored=True)
        back = _detection("11827")
        assert (back.state, back.withdrawal_reason, back.withdrawn_in_run) == ("open", None, None)
        assert _finding("CVE-2") == "open"

    def test_a_finding_first_seen_ignored_is_not_created(self) -> None:
        _load(_body(), 18, ignored=True)
        assert _detection("11827").state == "withdrawn"
        assert not get_model_class(neutral.FINDING_TYPE).objects.filter(**neutral.finding_key(KEY, "1001", "CVE-2")).exists()

    def test_without_the_opt_in_the_flag_is_only_stored(self) -> None:
        _load(_body(), 18)
        assert (_detection("11827").state, _detection("11827").is_ignored, _finding("CVE-2")) == ("open", "1", "open")

    def test_a_fixed_detection_is_resolved_even_when_ignored(self) -> None:
        fixed = _body().replace(b"<STATUS>Re-Opened</STATUS>", b"<STATUS>Fixed</STATUS>")
        _load(fixed, 18, ignored=True)
        assert _detection("11827").state == "resolved"


class TestFindingStatus:
    @staticmethod
    def _group(*states: str) -> neutral.Group:
        return neutral.Group("1001", "CVE-1", [neutral.Detection("1", str(n), s, None, None, None) for n, s in enumerate(states)])

    @pytest.mark.parametrize(("states", "status"), [
        (("open", "withdrawn"), "open"),
        (("resolved", "withdrawn"), "withdrawn"),  # part set aside is not a fix
        (("resolved", "resolved"), "resolved"),
        (("withdrawn",), "withdrawn"),
    ])
    def test_open_then_withdrawn_then_resolved(self, states: tuple[str, ...], status: str) -> None:
        assert self._group(*states).status == status


class TestFindingReason:
    @staticmethod
    def _detection(n: int, state: str, reason: str | None = None, hour: int | None = None) -> neutral.Detection:
        at = datetime(2026, 12, 11, hour, tzinfo=UTC) if hour is not None else None
        return neutral.Detection(str(n), str(n), state, None, None, None, withdrawal_reason=reason, withdrawn_at=at)

    @pytest.mark.spec("req-qualys-states-13")
    @pytest.mark.parametrize(("reason", "finding"), [
        ("absent from a complete read", "not_returned"),
        ("host absent from a complete read", "target_not_returned"),
        ("ignored in Qualys", "ignored_at_source"),
    ])
    def test_each_detection_reason_maps_to_the_convention(self, reason: str, finding: str) -> None:
        assert neutral.Group("1001", "CVE-1", [self._detection(1, "withdrawn", reason, 18)]).withdrawal_reason == finding

    @pytest.mark.spec("req-qualys-states-13")
    def test_the_detection_withdrawn_first_gives_the_reason(self) -> None:
        # QID 1 sorts first by key but was withdrawn later; the earlier withdrawal wins, and an unknown time sorts last.
        dets = [self._detection(1, "withdrawn", "ignored in Qualys", 20), self._detection(2, "withdrawn", "absent from a complete read", 18),
                self._detection(0, "withdrawn", "host absent from a complete read")]
        assert neutral.Group("1001", "CVE-1", dets).withdrawal_reason == "not_returned"

    @pytest.mark.parametrize("states", [("open", "withdrawn"), ("resolved",)])
    def test_an_open_or_resolved_finding_has_none(self, states: tuple[str, ...]) -> None:
        dets = [self._detection(n, s, "ignored in Qualys" if s == "withdrawn" else None, 18) for n, s in enumerate(states)]
        assert neutral.Group("1001", "CVE-1", dets).withdrawal_reason is None

    @pytest.mark.spec("req-qualys-states-14")
    def test_the_detection_withdrawn_first_gives_the_time(self) -> None:
        dets = [self._detection(1, "withdrawn", "ignored in Qualys", 20), self._detection(2, "withdrawn", "absent from a complete read", 18),
                self._detection(0, "withdrawn", "host absent from a complete read")]
        assert neutral.Group("1001", "CVE-1", dets).withdrawn_at == "2026-12-11T18:00:00+00:00"

    @pytest.mark.spec("req-qualys-states-14")
    def test_an_unknown_withdrawing_run_gives_no_time(self) -> None:
        assert neutral.Group("1001", "CVE-1", [self._detection(1, "withdrawn", "ignored in Qualys")]).withdrawn_at is None

    @pytest.mark.spec("req-qualys-states-14")
    @pytest.mark.parametrize("states", [("open", "withdrawn"), ("resolved",)])
    def test_an_open_or_resolved_finding_has_no_time(self, states: tuple[str, ...]) -> None:
        dets = [self._detection(n, s, "ignored in Qualys" if s == "withdrawn" else None, 18) for n, s in enumerate(states)]
        assert neutral.Group("1001", "CVE-1", dets).withdrawn_at is None


@pytest.mark.django_db
class TestFindingReasonOnTheGrid:
    @staticmethod
    def _reason(cve: str) -> str | None:
        return get_model_class(neutral.FINDING_TYPE).objects.get(**neutral.finding_key(KEY, "1001", cve)).withdrawal_reason

    @staticmethod
    def _at(cve: str) -> datetime | None:
        return get_model_class(neutral.FINDING_TYPE).objects.get(**neutral.finding_key(KEY, "1001", cve)).withdrawn_at

    @pytest.mark.spec("req-qualys-states-13")
    @pytest.mark.spec("req-qualys-states-14")
    def test_the_reason_is_written_kept_and_cleared(self) -> None:
        _load(_body(), 18)
        assert self._reason("CVE-2") is None
        _load(_body(), 19, ignored=True)
        assert (_finding("CVE-2"), self._reason("CVE-2")) == ("withdrawn", "ignored_at_source")
        assert self._at("CVE-2") == datetime(2026, 12, 11, 19, tzinfo=UTC)
        # The host leaves on a later complete read: CVE-2's finding keeps the reason it was withdrawn for, and
        # CVE-1's, withdrawn now, takes the host's.
        _load((FIXTURES / "hld-documented.xml").read_bytes(), 20, absence=True, ignored=True)
        assert (self._reason("CVE-2"), self._reason("CVE-1")) == ("ignored_at_source", "target_not_returned")
        assert (self._at("CVE-2"), self._at("CVE-1")) == (datetime(2026, 12, 11, 19, tzinfo=UTC), datetime(2026, 12, 11, 20, tzinfo=UTC))
        unignored = _body().replace(b"<IS_IGNORED>1</IS_IGNORED>", b"<IS_IGNORED>0</IS_IGNORED>")
        _load(unignored, 21, absence=True, ignored=True)
        assert (_finding("CVE-2"), self._reason("CVE-2"), self._at("CVE-2")) == ("open", None, None)
