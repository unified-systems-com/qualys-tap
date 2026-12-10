"""Shared hosts for Qualys hosts with no EC2 id: the ``qualys-host`` host type (George, 2026-11-29, Q53).

Host 1001 in the assembled fixture is an EC2 instance; :func:`_page_without_ec2` is the same host as Qualys reports
it without its cloud fields, as a host seen only over the network would be. The asset records are synthetic, in the
documented shape of the host asset search.
"""

import json
import re
from typing import Any

import pytest
import tap_plugin.aws_core.models  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from tap_plugin.computing_core import key_dimensions
from tap_plugin.qualys import shared_host
from tap_plugin.qualys.models import QualysHost, QualysScanRun
from tap_plugin.qualys.tests import runconfig
from tap_plugin.qualys.tests.test_qualys_aws import _page as aws_page
from tap_plugin.qualys.tests.test_qualys_collector import HOST, KEY, PASSWORD, _collector, no_sockets  # noqa: F401
from tap_plugin.qualys.tests.test_qualys_host_assets import AssetRouter
from tap_plugin.qualys.tests.test_qualys_host_interfaces import INTERFACES, _assets

from tap_grid.models import Edge, Entity
from tap_grid.registry import get_model_class

INSTANCE = "i-0abc123def4567890"
STABLE_ID = json.dumps(["acme-prod", "1001"], separators=(",", ":"))


@pytest.fixture
def secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    runconfig.install(monkeypatch, {"api_host": HOST, "subscription": "acme-prod", "username": "acme_ro", "password": PASSWORD,
                                    "sources": {"tags": False, "host_assets": True}})


def _page_without_ec2() -> bytes:
    body = aws_page().decode()
    body = re.sub(r"<CLOUD_(PROVIDER|SERVICE|RESOURCE_ID)>.*?</CLOUD_\1>\s*", "", body, flags=re.S)
    body = re.sub(r"<METADATA>.*?</METADATA>\s*", "", body, flags=re.S)
    assert "CLOUD_RESOURCE_ID" not in body
    return body.encode()


def _run(monkeypatch: pytest.MonkeyPatch, page: bytes) -> None:
    _collector(monkeypatch, AssetRouter(page1=(200, page, {}), assets=(200, _assets(INTERFACES), {}))).run()


def _host(host_type: str, stable_id: str, model: Any = None) -> Any:
    model = model or get_model_class(shared_host.HOST_TYPE)
    return model.find_existing(**{key_dimensions.HOST_TYPE_ENTRY: host_type, "stable_id": stable_id})


def _interfaces(host: Any) -> set[tuple[str, bool]]:
    """Each interface the host contains, by any edge ever written, as (name, still live)."""
    ends = Edge.all_objects.filter(edge_type=shared_host.CONTAINS_INTERFACE, from_entity_id=host.entity_id).values_list("to_entity_id", flat=True)
    return {(e.name, e.deleted_at is None) for e in Entity.objects.filter(id__in=list(ends))}


class TestTheKey:
    @pytest.mark.spec("req-qualys-installed-software-5")
    def test_a_host_with_no_ec2_id_is_numbered_by_qualys_within_its_subscription(self) -> None:
        assert shared_host.host_key({"host_id": "1001", "ip": "10.0.0.1"}, KEY) == ("qualys-host", STABLE_ID)
        for tracking in ("IP", "DNS", "NETBIOS", "AGENT"):
            assert shared_host.host_key({"host_id": "1001", "tracking_method": tracking}, KEY) == ("qualys-host", STABLE_ID)
        assert shared_host.host_key({"host_id": "1001", "cloud_provider": "AZURE", "cloud_service": "VM", "cloud_resource_id": INSTANCE}, KEY)[0] == "qualys-host"

    @pytest.mark.spec("req-qualys-installed-software-5")
    def test_an_ec2_id_wins_and_an_unusable_host_id_has_no_key(self) -> None:
        ec2 = {"host_id": "1001", "cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE}
        assert shared_host.host_key(ec2, KEY) == ("aws-ec2", INSTANCE)
        assert shared_host.host_key({"host_id": "10a1"}, KEY) is None
        assert shared_host.host_key({}, KEY) is None
        assert shared_host.qualys_host_key(json.dumps(["x" * 300]), "1001") is None  # longer than stable_id stores

    @pytest.mark.spec("req-qualys-installed-software-6")
    def test_a_host_repeated_with_and_without_its_instance_is_keyed_once_by_it(self) -> None:
        ec2 = {"host_id": "1001", "cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE, "os": "Ubuntu 22.04"}
        bare = {"host_id": "1001", "os": "Windows Server 2019"}  # a stale record: the EC2 record's OS must decide the packages
        assets = {"1001": {"software": [{"name": "bash", "version": "5.1-6ubuntu1"}]}}
        for hosts in ([bare, ec2], [ec2, bare]):
            nodes, edges, _, _ = shared_host.build(hosts, assets, _Grid(), KEY)
            assert [n["node"]["stable_id"] for n in nodes if n["entity"]["entity_type"] == shared_host.HOST_TYPE] == [INSTANCE]
            assert len([e for e in edges if e["edge"]["edge_type"] == shared_host.TRACKS_HOST]) == 1
            assert [e["edge"]["to_key"]["key"]["name"] for e in edges if e["edge"]["edge_type"] == shared_host.INSTALLS_PACKAGE] == ["bash"]
            retired = shared_host.retirements(hosts, assets, _Grid(held=True), KEY, assets_read=True)
            assert [(t["entity_id"], t["entity_type"]) for t in retired] == [("old", shared_host.HOST_TYPE)]

    def test_two_subscriptions_are_two_hosts(self) -> None:
        other = json.dumps(["acme-dev"], separators=(",", ":"))
        assert shared_host.qualys_host_key(KEY, "1001") != shared_host.qualys_host_key(other, "1001")


class _Grid:
    """No grid holdings, except the qualys-host host of 1001 when ``held``."""

    def __init__(self, held: bool = False) -> None:
        self.held = held

    def held_keys(self, entity_type: str, keys: Any) -> set[Any]:
        return set()

    def held_packages(self, keys: Any) -> set[Any]:
        return set()

    def default_dimensions(self, entity_type: str) -> dict[str, str]:
        return {}

    def contained_interfaces(self, keys: Any) -> dict[Any, Any]:
        key = ("qualys-host", STABLE_ID)
        return {key: ("old", [])} if self.held and key in set(keys) else {}


@pytest.mark.django_db
class TestOnTheGrid:
    @pytest.mark.spec("req-qualys-installed-software-5")
    def test_a_host_with_no_ec2_id_becomes_a_qualys_host_with_its_interfaces(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _run(monkeypatch, _page_without_ec2())
        host = _host("qualys-host", STABLE_ID)
        assert host is not None and host.kind is None  # key fields only
        assert host.entity.name == "ip-10-0-1-15.ec2.internal"  # the DNS name Qualys reports, never part of the key
        qualys = QualysHost.objects.get(subscription_key=KEY, host_id="1001")
        assert Edge.objects.filter(edge_type=shared_host.TRACKS_HOST, from_entity_id=qualys.entity_id, to_entity_id=host.entity_id).exists()
        assert _interfaces(host) == {("ens5", True), ("docker0", True)}
        assert _host("aws-ec2", INSTANCE) is None

    @pytest.mark.spec("req-qualys-installed-software-6")
    def test_an_ec2_id_reported_later_retires_the_qualys_host_and_its_interfaces(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _run(monkeypatch, _page_without_ec2())
        old = _host("qualys-host", STABLE_ID)
        _run(monkeypatch, aws_page())
        assert _host("qualys-host", STABLE_ID) is None
        assert Entity.objects.get(id=old.entity_id).deleted_at is not None
        assert _interfaces(old) == {("ens5", False), ("docker0", False)}  # retired with their host
        new = _host("aws-ec2", INSTANCE)
        assert new is not None and _interfaces(new) == {("ens5", True), ("docker0", True)}
        # One machine, one live host. The page's other hosts are written too, so look at host 1001's edges only.
        qualys = QualysHost.objects.get(subscription_key=KEY, host_id="1001")
        live_tracks = Edge.objects.filter(edge_type=shared_host.TRACKS_HOST, from_entity_id=qualys.entity_id)
        assert [e.to_entity_id for e in live_tracks] == [new.entity_id]
        runs = QualysScanRun.objects.filter(subscription_key=KEY).order_by("started_at")
        assert runs.last().counters["shared_hosts_retired"] == 1

    @pytest.mark.spec("req-qualys-installed-software-6")
    def test_a_run_that_keys_the_host_the_same_way_retires_nothing(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _run(monkeypatch, _page_without_ec2())
        _run(monkeypatch, _page_without_ec2())
        assert _host("qualys-host", STABLE_ID) is not None
        assert all("shared_hosts_retired" not in r.counters for r in QualysScanRun.objects.filter(subscription_key=KEY))
