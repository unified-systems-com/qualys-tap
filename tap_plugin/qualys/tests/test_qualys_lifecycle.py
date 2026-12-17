"""A host's lifecycle as its cloud provider states it (req-qualys-lifecycle; George, Q207 and Q208, 2026-12-17).

Each run goes through the real GRIFT importer, batch by batch as a run writes it, and reads back through the models.
The assembled page's host 1001 is EC2 instance i-0abc123def4567890 and carries 6666666 (Active, CVE-1), 38170 (Fixed),
11827 (Re-Opened, IS_IGNORED 1, CVE-2) and 45038 (Active). Its ``instanceState`` attribute is added per test.
"""

import uuid
from datetime import UTC, datetime
from typing import Any, ClassVar

import pytest
import tap_plugin.aws_core.models  # trigger model registration
import tap_plugin.compliance_core.models  # trigger model registration
import tap_plugin.computing_core.models  # trigger model registration
from django.apps import apps
from tap_grid.grift.importer import grift_import
from tap_grid.grift.upgrade import build_header
from tap_grid.models import Entity
from tap_grid.registry import get_model_class

import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from tap_plugin.qualys import credential as cred
from tap_plugin.qualys import lifecycle, neutral
from tap_plugin.qualys.decompose import (
    COMPLETE,
    WINDOW,
    Result,
    Run,
    decompose,
    documents,
)
from tap_plugin.qualys.identity import subscription_key
from tap_plugin.qualys.models import QualysDetection, QualysHost
from tap_plugin.qualys.parse import parse_detection_page
from tap_plugin.qualys.store import GridStore
from tap_plugin.qualys.tests.test_qualys_neutral import _body, _kb, _vuln

KEY = subscription_key("acme")
HOST = "https://qualysapi.qg2.apps.qualys.com"
INSTANCE = "i-0abc123def4567890"
ENI = "eni-0123456789abcdef0"
_KB = _kb(_vuln("6666666", "CVE-1"), _vuln("38170"), _vuln("11827", "CVE-2"), _vuln("45038"))
_ATTRIBUTE = "<ATTRIBUTE><NAME><![CDATA[{name}]]></NAME><LAST_STATUS><![CDATA[Success]]></LAST_STATUS><VALUE><![CDATA[{value}]]></VALUE></ATTRIBUTE>"


def _page(state: str | None, *, detections: bool = True) -> bytes:
    """The assembled page with the host's EC2 state, and with all its detections or only 45038 (a read that returns the
    host but not the detections in question, as a window read can; a detection list may not be empty)."""
    extra = _ATTRIBUTE.format(name="instanceState", value=state) if state is not None else ""
    extra += _ATTRIBUTE.format(name="latest/dynamic/instance-identity/document/accountId", value="123456789012")
    body = _body(**{"</EC2>": f"{extra}</EC2>"})
    if not detections:
        start, end = body.index(b"<DETECTION_LIST>") + len(b"<DETECTION_LIST>\n"), body.index(b"<QID>45038</QID>")
        end = body.rindex(b"<DETECTION>", start, end)
        body = body[:start] + body[end:]
    return body


def _load(body: bytes, hour: int, *, retire: tuple[str, ...] = (), suspend: tuple[str, ...] = (), provider_nodes: str = "none",
          aws: bool = False, kind: str = COMPLETE, assets: dict[str, Any] | None = None, ignored: bool = False) -> tuple[Run, Result]:
    at = datetime(2026, 12, 17, hour, tzinfo=UTC)
    run = Run(api_host=HOST, instance_name="acme", source="file", read_kind=kind, started_at=at, read_at=at, applied_filter={},
              retire_on=frozenset(retire), suspend_on=frozenset(suspend), provider_nodes=provider_nodes, aws=aws, host_assets=assets,
              ignored_leaves_open_set=ignored)
    result = decompose(run, [parse_detection_page(body)], _KB, GridStore())
    for doc in documents(result, run):
        imported = grift_import(doc)
        assert not imported.errors, imported.errors
    return run, result


def _detection(qid: str) -> Any:
    return QualysDetection.objects.get(subscription_key=KEY, host_id="1001", qid=qid)


def _host() -> Any:
    return QualysHost.objects.get(subscription_key=KEY, host_id="1001")


def _finding(cve: str) -> Any:
    return get_model_class(neutral.FINDING_TYPE).objects.get(**neutral.finding_key(KEY, "1001", cve))


def _model(name: str) -> Any:
    return apps.get_model("aws_core", name)


@pytest.mark.spec("req-qualys-lifecycle-1")
class TestTheTable:
    @pytest.mark.parametrize(("state", "word"), [("pending", "running"), ("running", "running"), ("RUNNING", "running"), ("stopping", "stopped"),
                                                 ("stopped", "stopped"), ("shutting-down", "terminated"), ("Terminated", "terminated"),
                                                 ("rebooting", "unknown"), ("", "unknown")])
    def test_ec2_states(self, state: str, word: str) -> None:
        host = {"cloud_provider": "AWS", "cloud_service": "EC2", "ec2_metadata": {"instanceState": state}}
        assert lifecycle.lifecycle(host) == word

    @pytest.mark.parametrize("host", [{}, {"cloud_provider": "Azure", "cloud_service": "VM", "ec2_metadata": {"instanceState": "stopped"}},
                                      {"cloud_provider": "AWS", "cloud_service": "EC2", "ec2_metadata": None}])
    def test_anything_else_is_unknown(self, host: dict[str, Any]) -> None:
        assert lifecycle.lifecycle(host) == lifecycle.UNKNOWN


@pytest.mark.spec("req-qualys-lifecycle-2")
class TestTheSettings:
    @staticmethod
    def _settings(**changes: Any) -> dict[str, Any]:
        from tap_plugin.qualys.tests.runconfig import split

        _, settings = split({})
        return {**settings, **changes}

    def test_declared_settings_are_read(self) -> None:
        sub = cred.subscription_from_settings(self._settings(retire_on=["terminated"], suspend_on=["stopped"], provider_nodes="minted"), "acme")
        assert (sub.retire_on, sub.suspend_on, sub.provider_nodes) == (frozenset({"terminated"}), frozenset({"stopped"}), "minted")

    @pytest.mark.parametrize("changes", [{"retire_on": ["unknown"]}, {"suspend_on": ["unknown"]}, {"provider_nodes": "all"}])
    def test_unknown_and_other_values_are_refused(self, changes: dict[str, Any]) -> None:
        with pytest.raises(cred.SettingsError):
            cred.subscription_from_settings(self._settings(**changes), "acme")

    def test_a_word_in_both_lists_is_refused_by_name(self) -> None:
        with pytest.raises(cred.SettingsError, match="stopped is in both"):
            cred.subscription_from_settings(self._settings(retire_on=["stopped", "terminated"], suspend_on=["stopped"]), "acme")

    @pytest.mark.parametrize("name", ["retire_on", "suspend_on", "provider_nodes"])
    def test_each_is_required(self, name: str) -> None:
        settings = self._settings()
        del settings[name]
        with pytest.raises(cred.SettingsError):
            cred.subscription_from_settings(settings, "acme")
        with pytest.raises(ValueError, match=name):
            cred.settings_5_to_6(settings)

    def test_the_step_passes_declared_settings_through(self) -> None:
        assert cred.settings_5_to_6(self._settings()) == self._settings()


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-lifecycle-3")
class TestRetire:
    def test_a_terminated_host_is_withdrawn_with_its_open_detections(self) -> None:
        _load(_page("running"), 10, retire=("terminated",))
        assert (_host().state, _detection("6666666").state, _finding("CVE-1").status) == ("current", "open", "open")
        second, result = _load(_page("terminated"), 11, retire=("terminated",))
        host = _host()
        assert (host.state, host.withdrawn_in_run) == ("withdrawn", second.run_id)
        gone = _detection("6666666")
        assert (gone.state, gone.withdrawal_reason, gone.withdrawn_in_run) == ("withdrawn", "host retired at source", second.run_id)
        assert _detection("38170").state == "resolved"  # a fix is still a fix
        finding = _finding("CVE-1")
        assert (finding.status, finding.withdrawal_reason) == ("withdrawn", "target_retired_at_source")
        assert result.counters["hosts_retired"] == 1 and result.counters["hosts_lifecycle_terminated"] == 1

    def test_a_held_open_detection_the_read_did_not_return_is_withdrawn_too(self) -> None:
        _load(_page("running"), 10, retire=("terminated",))
        _load(_page("terminated", detections=False), 11, retire=("terminated",), kind=WINDOW)
        assert (_detection("6666666").state, _detection("6666666").withdrawal_reason) == ("withdrawn", "host retired at source")
        assert _finding("CVE-1").status == "withdrawn"

    def test_a_later_read_in_the_same_state_keeps_the_first_withdrawal(self) -> None:
        _load(_page("running"), 10, retire=("terminated",))
        second, _ = _load(_page("terminated"), 11, retire=("terminated",))
        _, result = _load(_page("terminated"), 12, retire=("terminated",))
        assert _host().withdrawn_in_run == second.run_id and _detection("6666666").withdrawn_in_run == second.run_id
        assert "hosts_returning" not in result.counters

    def test_a_stop_then_a_termination_gives_every_detection_the_retire_reason(self) -> None:
        _load(_page("running"), 10, suspend=("stopped",), retire=("terminated",))
        _load(_page("stopped"), 11, suspend=("stopped",), retire=("terminated",))
        third, _ = _load(_page("terminated", detections=False), 12, suspend=("stopped",), retire=("terminated",), kind=WINDOW)
        held = _detection("6666666")
        assert (held.withdrawal_reason, held.withdrawn_in_run) == ("host retired at source", third.run_id)
        assert _finding("CVE-1").withdrawal_reason == "target_retired_at_source"

    def test_without_the_list_nothing_is_retired(self) -> None:
        _load(_page("terminated"), 10)
        assert (_host().state, _detection("6666666").state) == ("current", "open")


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-lifecycle-4")
class TestSuspend:
    def test_a_stopped_host_stays_current_and_its_detections_leave_the_open_set(self) -> None:
        _load(_page("running"), 10, suspend=("stopped",))
        second, result = _load(_page("stopped"), 11, suspend=("stopped",))
        assert _host().state == "current"
        held = _detection("6666666")
        assert (held.state, held.withdrawal_reason, held.withdrawn_in_run) == ("withdrawn", "host suspended at source", second.run_id)
        finding = _finding("CVE-1")
        assert (finding.status, finding.withdrawal_reason) == ("withdrawn", "suspended_at_source")
        assert result.counters["hosts_suspended"] == 1

    @pytest.mark.spec("req-qualys-lifecycle-5")
    def test_a_start_reopens_and_keeps_the_clock(self) -> None:
        _load(_page("running"), 10, suspend=("stopped",))
        clock = _finding("CVE-1").first_detected_at
        assert clock is not None
        _load(_page("stopped"), 11, suspend=("stopped",))
        assert _finding("CVE-1").status == "withdrawn"
        # The start returns the host but none of its detections: they reopen without waiting for a rescan.
        _, result = _load(_page("running", detections=False), 12, suspend=("stopped",), kind=WINDOW)
        reopened = _detection("6666666")
        assert (reopened.state, reopened.withdrawal_reason, reopened.withdrawn_in_run) == ("open", None, None)
        finding = _finding("CVE-1")
        assert (finding.status, finding.withdrawal_reason, finding.first_detected_at) == ("open", None, clock)
        assert result.counters["detections_reopened_lifecycle"] >= 1

    @pytest.mark.spec("req-qualys-lifecycle-6")
    def test_an_unknown_state_never_suspends(self) -> None:
        _load(_page("running"), 10, suspend=("stopped",), retire=("terminated",))
        _, result = _load(_page("hibernating"), 11, suspend=("stopped",), retire=("terminated",))
        assert (_host().state, _detection("6666666").state) == ("current", "open")
        assert result.counters["hosts_lifecycle_unknown"] == 1

    def test_an_ignored_detection_stays_ignored_through_a_stop_and_a_start(self) -> None:
        # 11827 is ignored in Qualys. With the opt-in, the ignore is the operator's decision about that detection, so it
        # keeps its reason while the host is stopped, and a start that does not return it does not reopen it.
        _load(_page("running"), 10, suspend=("stopped",), ignored=True)
        assert _detection("11827").withdrawal_reason == "ignored in Qualys"
        _load(_page("stopped"), 11, suspend=("stopped",), ignored=True)
        assert (_detection("11827").withdrawal_reason, _detection("6666666").withdrawal_reason) == ("ignored in Qualys", "host suspended at source")
        _load(_page("running", detections=False), 12, suspend=("stopped",), ignored=True, kind=WINDOW)
        assert (_detection("11827").state, _detection("11827").withdrawal_reason) == ("withdrawn", "ignored in Qualys")
        assert _detection("6666666").state == "open"


def _another_source_reads(instance_id: str) -> None:
    """A batch of another source (aws_core's collector, here) re-reads the instance unchanged."""
    instance = _model("Ec2Instance").objects.select_related("entity").get(instance_id=instance_id)
    doc: dict[str, Any] = {"_reserved": {}, "batches": [{
        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": "aws_core read", "dimensions": {}},
        "batch_node": {"source": "tap_plugin.aws_core", "name": "aws_core read"},
        "nodes": [{"entity": {"ref": "i", "entity_type": "aws_core__aws_ec2_instance", "name": instance.entity.name, "dimensions": dict(instance.entity.dimensions)},
                   "node": {"instance_id": instance_id}}],
        "edges": []}]}
    assert not grift_import({"metadata": build_header(doc), **doc}).errors


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-lifecycle-7")
class TestProviderNodes:
    _ASSETS: ClassVar[dict[str, Any]] = {"1001": {"interfaces": [{"interface_id": ENI}]}}

    def _live(self, name: str, **key: str) -> bool:
        return _model(name).objects.filter(**key, entity__deleted_at__isnull=True).exists()

    def test_what_qualys_minted_is_tombstoned_on_a_retire_state(self) -> None:
        _load(_page("running"), 10, retire=("terminated",), provider_nodes="minted", aws=True, assets=self._ASSETS)
        assert self._live("Ec2Instance", instance_id=INSTANCE) and self._live("Ec2NetworkInterface", ec2_network_interface_id=ENI)
        _, result = _load(_page("terminated"), 11, retire=("terminated",), provider_nodes="minted", aws=True, assets=self._ASSETS)
        assert not self._live("Ec2Instance", instance_id=INSTANCE) and not self._live("Ec2NetworkInterface", ec2_network_interface_id=ENI)
        assert result.counters["provider_nodes_retired"] == 2
        # Shared network records stay, and nothing is minted again for the retired host.
        assert self._live("AwsAccount", account_id="123456789012")
        _, again = _load(_page("terminated"), 12, retire=("terminated",), provider_nodes="minted", aws=True, assets=self._ASSETS)
        assert not self._live("Ec2Instance", instance_id=INSTANCE) and "aws_ec2_instance_created" not in again.counters
        assert Entity.objects.filter(entity_type="aws_core__aws_ec2_instance", deleted_at__isnull=True).count() == 0

    def test_an_interface_now_attached_to_another_live_instance_is_left(self) -> None:
        _load(_page("running"), 10, retire=("terminated",), provider_nodes="minted", aws=True, assets=self._ASSETS)
        other = "i-0fedcba9876543210"
        doc: dict[str, Any] = {"_reserved": {}, "batches": [{
            "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": "aws_core read", "dimensions": {}},
            "batch_node": {"source": "tap_plugin.aws_core", "name": "aws_core read"},
            "nodes": [{"entity": {"ref": "o", "entity_type": "aws_core__aws_ec2_instance", "name": other, "dimensions": {}},
                       "node": {"instance_id": other, "name": other}}],
            "edges": [{"entity": {"ref": "e", "entity_type": "edge", "name": "ATTACHED_TO_INSTANCE__aws_core", "dimensions": {}},
                       "edge": {"from_key": {"entity_type": "aws_core__aws_ec2_network_interface", "key": {"ec2_network_interface_id": ENI}},
                                "to_ref": "o", "edge_type": "ATTACHED_TO_INSTANCE__aws_core", "properties": {}}}]}]}
        imported = grift_import({"metadata": build_header(doc), **doc})
        assert not imported.errors, imported.errors
        _, result = _load(_page("terminated"), 11, retire=("terminated",), provider_nodes="minted", aws=True, assets=self._ASSETS)
        assert not self._live("Ec2Instance", instance_id=INSTANCE)
        assert self._live("Ec2NetworkInterface", ec2_network_interface_id=ENI) and result.counters["provider_nodes_retired"] == 1

    def test_an_instance_another_source_holds_is_kept_and_counted(self) -> None:
        _load(_page("running"), 10, retire=("terminated",), provider_nodes="minted", aws=True)
        _another_source_reads(INSTANCE)
        _, result = _load(_page("terminated"), 11, retire=("terminated",), provider_nodes="minted", aws=True)
        assert self._live("Ec2Instance", instance_id=INSTANCE)
        assert result.counters["provider_nodes_kept_held_by_another_source"] == 1 and "provider_nodes_retired" not in result.counters

    def test_the_interface_of_an_instance_another_source_holds_is_kept(self) -> None:
        _load(_page("running"), 10, retire=("terminated",), provider_nodes="minted", aws=True, assets=self._ASSETS)
        _another_source_reads(INSTANCE)
        _, result = _load(_page("terminated"), 11, retire=("terminated",), provider_nodes="minted", aws=True, assets=self._ASSETS)
        assert self._live("Ec2Instance", instance_id=INSTANCE) and self._live("Ec2NetworkInterface", ec2_network_interface_id=ENI)
        assert "provider_nodes_retired" not in result.counters

    def test_an_instance_a_current_host_still_names_is_kept(self) -> None:
        _load(_page("running"), 10, retire=("terminated",), provider_nodes="minted", aws=True)
        # A second Qualys host names the same instance and reads running; the first reads terminated.
        body = _page("terminated")
        second = body[body.index(b"<HOST>"):body.index(b"</HOST>") + len(b"</HOST>")].replace(b"<ID>1001</ID>", b"<ID>1002</ID>", 1)
        second = second.replace(b"<![CDATA[terminated]]>", b"<![CDATA[running]]>", 1)
        body = body.replace(b"</HOST_LIST>", second + b"\n</HOST_LIST>", 1)
        _, result = _load(body, 11, retire=("terminated",), provider_nodes="minted", aws=True)
        assert self._live("Ec2Instance", instance_id=INSTANCE)
        assert result.counters["provider_nodes_kept_named_by_a_current_host"] == 1 and "provider_nodes_retired" not in result.counters

    def test_with_none_nothing_is_tombstoned(self) -> None:
        _load(_page("running"), 10, retire=("terminated",), provider_nodes="none", aws=True)
        _, result = _load(_page("terminated"), 11, retire=("terminated",), provider_nodes="none", aws=True)
        assert self._live("Ec2Instance", instance_id=INSTANCE)
        assert _model("Ec2Instance").objects.get(instance_id=INSTANCE).state == "terminated"  # req-qualys-aws-7 still applies
        assert "provider_nodes_retired" not in result.counters
