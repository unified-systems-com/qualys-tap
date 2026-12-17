"""The optional AWS side (req-qualys-aws): aws_core nodes and edges minted from what Qualys reports.

The METADATA attributes added to the assembled fixture carry synthetic values under the names a live subscription
returned (field report, 2026-11-23, Q38d).
"""

import uuid
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.aws_core.models  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from django.apps import apps
from tap_plugin.qualys import aws_mint
from tap_plugin.qualys.tests import runconfig
from tap_plugin.qualys.models import QualysHost
from tap_plugin.qualys.tests.test_qualys_collector import (  # noqa: F401
    HOST,
    KEY,
    PASSWORD,
    Router,
    _collector,
    _fixture,
    no_sockets,
)

from tap_grid.dimension_names import view
from tap_grid.models import Edge, Entity
from tap_grid.services import create_node

INSTANCE = "i-0abc123def4567890"
METADATA = {
    "latest/dynamic/instance-identity/document/accountId": "123456789012",
    "latest/dynamic/instance-identity/document/availabilityZone": "us-east-1a",
    "latest/dynamic/instance-identity/document/imageId": "ami-0123456789abcdef0",
    "latest/dynamic/instance-identity/document/instanceType": "t3.medium",
    "latest/dynamic/instance-identity/document/privateIp": "10.0.1.15",
    "latest/meta-data/public-ipv4": "",
    "instanceState": "running",
    "vpcId": "vpc-0123abcd",
    "subnetId": "subnet-0456efab",
    "groupId": "sg-0aaa1111",
    "groupName": "web",
    "ownerId": "123456789012",
    "keyName": "deploy",
}
CLOUD_TAGS = [("Name", "web-1"), ("Env", "prod"), ("Owner", "")]


def _page() -> bytes:
    body = _fixture("hld-ec2-assembled.xml").decode()
    attributes = "".join(
        f"<ATTRIBUTE><NAME><![CDATA[{name}]]></NAME><LAST_STATUS>Success</LAST_STATUS><VALUE><![CDATA[{value}]]></VALUE>"
        "<LAST_SUCCESS_DATE>2026-11-22T10:00:00Z</LAST_SUCCESS_DATE></ATTRIBUTE>"
        for name, value in METADATA.items()
    )
    body = body.replace("</EC2>\n</METADATA>", f"{attributes}</EC2>\n</METADATA>", 1)
    tags = "".join(f"<CLOUD_TAG><NAME>{n}</NAME><VALUE>{v}</VALUE><LAST_SUCCESS_DATE>2026-11-20T00:00:00Z</LAST_SUCCESS_DATE></CLOUD_TAG>" for n, v in CLOUD_TAGS)
    assert body.count("</METADATA>") == 1
    return body.replace("</METADATA>", f"</METADATA>\n<CLOUD_PROVIDER_TAGS>{tags}</CLOUD_PROVIDER_TAGS>", 1).encode()


@pytest.fixture
def secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    def write(integrations: dict[str, bool] | None = None) -> None:
        data: dict[str, Any] = {"api_host": HOST, "subscription": "acme-prod", "username": "acme_ro", "password": PASSWORD,
                                "sources": {"tags": False}}
        if integrations is not None:
            data["integrations"] = integrations
        runconfig.install(monkeypatch, data)
    write({"aws": True})
    return write


def _model(name: str) -> Any:
    return apps.get_model("aws_core", name)


def _router() -> Router:
    return Router(page1=(200, _page(), {}))


def _edge_pairs(slug: str) -> set[tuple[str, str]]:
    names = {e.id: e.name for e in Entity.objects.all()}
    return {(names.get(e.from_entity_id), names.get(e.to_entity_id)) for e in Edge.objects.filter(edge_type=slug)}


@pytest.mark.django_db
class TestMinting:
    @pytest.mark.spec("req-qualys-aws-1")
    def test_every_aws_record_qualys_reports_is_minted_with_aws_cores_edges(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _collector(monkeypatch, _router()).run()
        instance = _model("Ec2Instance").objects.get(instance_id=INSTANCE)
        assert (instance.ami_id, instance.ec2_type, instance.private_ip, instance.state) == ("ami-0123456789abcdef0", "t3.medium", "10.0.1.15", "running")
        assert instance.tags == {"Name": "web-1", "Env": "prod", "Owner": ""}
        assert instance.public_ip is None  # reported empty, so not written
        assert _model("Vpc").objects.filter(vpc_id="vpc-0123abcd").exists()
        assert _model("Subnet").objects.get(subnet_id="subnet-0456efab").availability_zone == "us-east-1a"
        assert _model("SecurityGroup").objects.get(group_id="sg-0aaa1111").name == "web"
        assert _model("AwsAccount").objects.filter(account_id="123456789012").exists()
        assert _model("AwsAccountRegion").objects.filter(account_id="123456789012", region_code="us-east-1").exists()
        assert _edge_pairs("PARTITIONED_INTO_SUBNET__aws_core") == {("vpc-0123abcd", "subnet-0456efab")}
        assert _edge_pairs("RESIDES_IN_VPC__aws_core") == {("web", "vpc-0123abcd")}
        assert _edge_pairs("HOSTS_EC2_INSTANCE__aws_core") == {("123456789012/us-east-1", INSTANCE)}
        assert _edge_pairs("RESIDES_IN_SUBNET__aws_core") == {(INSTANCE, "subnet-0456efab")}
        # Account and region are aws_core's dimensions, never a BELONGS_TO_ACCOUNT edge (req-aws-core-account-dimension).
        assert not _edge_pairs("BELONGS_TO_ACCOUNT__aws_core")
        assert view(instance.entity.dimensions)["aws.account"] == "123456789012" and view(instance.entity.dimensions)["aws.region"] == "us-east-1"
        # A VPC gets its region but not the instance's account: a shared VPC is another account's.
        vpc_dims = view(_model("Vpc").objects.get(vpc_id="vpc-0123abcd").entity.dimensions)
        assert vpc_dims.get("aws.region") == "us-east-1" and "aws.account" not in vpc_dims
        assert not _edge_pairs("HOSTS_VPC__aws_core") and not _edge_pairs("HOSTS_SUBNET__aws_core")
        # USES_SECURITY_GROUP__aws_core is written exactly when the installed aws_core declares it (aws-core-tap#294).
        from tap_grid.constraints import get_edge_type_constraints

        declared = get_edge_type_constraints(aws_mint.USES_SECURITY_GROUP) is not None
        assert Edge.objects.filter(edge_type=aws_mint.USES_SECURITY_GROUP).exists() == declared
        # The Qualys host links to the instance it minted.
        host = QualysHost.objects.get(subscription_key=KEY, host_id="1001")
        assert host.ec2_metadata["keyName"] == "deploy" and host.ec2_metadata["latest/meta-data/public-ipv4"] == ""
        assert host.ec2_metadata_status["vpcId"] == {"last_status": "Success", "last_success_date": "2026-11-22T10:00:00Z", "last_error_date": None, "last_error": None}
        assert host.cloud_tags == [{"name": "Name", "value": "web-1"}, {"name": "Env", "value": "prod"}, {"name": "Owner", "value": ""}]
        assert Edge.objects.filter(edge_type="TRACKS_EC2_INSTANCE__qualys", from_entity_id=host.entity_id).exists()

    @pytest.mark.spec("req-qualys-aws-2")
    def test_a_node_aws_core_holds_is_never_rewritten(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        assert create_node("aws_core__aws_ec2_instance", {"instance_id": INSTANCE, "name": "web-1 (boto)", "state": "running", "ami_id": "ami-boto"}).success
        assert create_node("aws_core__aws_vpc", {"vpc_id": "vpc-0123abcd", "name": "main", "cidr_block": "10.9.0.0/16", "tags": {"k": "v"}}).success
        _collector(monkeypatch, _router()).run()
        instance = _model("Ec2Instance").objects.get(instance_id=INSTANCE)
        assert (instance.name, instance.state, instance.ami_id, instance.tags) == ("web-1 (boto)", "running", "ami-boto", None)
        vpc = _model("Vpc").objects.get(vpc_id="vpc-0123abcd")
        assert (vpc.name, vpc.cidr_block, vpc.tags) == ("main", "10.9.0.0/16", {"k": "v"})
        # Edges between a minted node and a held one are written; between two held ones they are aws_core's.
        assert _edge_pairs("PARTITIONED_INTO_SUBNET__aws_core") == {("main", "subnet-0456efab")}
        assert _edge_pairs("HOSTS_EC2_INSTANCE__aws_core") == {("123456789012/us-east-1", "web-1 (boto)")}
        from tap_plugin.qualys.models import QualysScanRun

        run = QualysScanRun.objects.get(subscription_key=KEY)
        assert run.counters["aws_ec2_instance_held"] == 1 and run.counters["aws_vpc_held"] == 1 and "aws_ec2_instance_created" not in run.counters

    @pytest.mark.spec("req-qualys-aws-3")
    def test_off_by_default_mints_nothing(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        secrets(None)
        _collector(monkeypatch, _router()).run()
        assert not _model("Vpc").objects.exists() and not _model("Ec2Instance").objects.exists()
        assert QualysHost.objects.get(subscription_key=KEY, host_id="1001").cloud_tags is not None  # read either way

    @pytest.mark.spec("req-qualys-aws-3")
    def test_without_aws_core_it_mints_nothing(self) -> None:
        class NoAws:
            def held_keys(self, entity_type: str, keys: Any) -> None:
                return None

            def has_edge_type(self, slug: str) -> bool:
                return False

            def default_dimensions(self, entity_type: str) -> dict[str, str]:
                return {}

        host = {"cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE, "ec2_metadata": METADATA, "cloud_tags": None}
        got = aws_mint.mint([host], NoAws(), network_owner="unknown")
        assert got.absent and not got.nodes and not got.edges


def _state_router(state: str) -> Router:
    return Router(page1=(200, _page().replace(b"<![CDATA[running]]>", f"<![CDATA[{state}]]>".encode(), 1), {}))


def _another_source_reads(**fields: Any) -> None:
    """A batch of another source (aws_core's collector, here) writes the instance, as its read of AWS would."""
    from tap_grid.grift.importer import grift_import
    from tap_grid.grift.upgrade import build_header

    instance = _model("Ec2Instance").objects.select_related("entity").get(instance_id=INSTANCE)
    doc: dict[str, Any] = {"_reserved": {}, "batches": [{
        "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": "aws_core read", "dimensions": {}},
        "batch_node": {"source": "tap_plugin.aws_core", "name": "aws_core read"},
        "nodes": [{"entity": {"ref": "i", "entity_type": aws_mint.INSTANCE, "name": instance.entity.name, "dimensions": dict(instance.entity.dimensions)},
                   "node": {"instance_id": INSTANCE, **fields}}],
        "edges": []}]}
    imported = grift_import({"metadata": build_header(doc), **doc})
    assert not imported.errors, imported.errors


def _run_counters() -> dict[str, int]:
    from tap_plugin.qualys.models import QualysScanRun

    return QualysScanRun.objects.filter(subscription_key=KEY).order_by("-started_at").first().counters


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-aws-7")
class TestTheInstanceState:
    """An instance Qualys minted gets the state Qualys later reports; one another source holds keeps its own (#170)."""

    def test_a_later_state_reaches_an_instance_qualys_minted(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _collector(monkeypatch, _router()).run()
        before = _model("Ec2Instance").objects.select_related("entity").get(instance_id=INSTANCE)
        assert before.state == "running"
        _collector(monkeypatch, _state_router("terminated")).run()
        after = _model("Ec2Instance").objects.select_related("entity").get(instance_id=INSTANCE)
        assert after.state == "terminated"  # as Qualys reports it
        # Only the state moves: every other field, the name and the dimensions are as minted.
        assert (after.ami_id, after.ec2_type, after.private_ip, after.tags) == (before.ami_id, before.ec2_type, before.private_ip, before.tags)
        assert (after.entity.name, view(after.entity.dimensions)) == (before.entity.name, view(before.entity.dimensions))
        assert after.entity.version == before.entity.version + 1
        counters = _run_counters()
        assert counters[aws_mint.STATE_UPDATED] == 1 and aws_mint.HELD_ELSEWHERE not in counters

    def test_the_same_state_writes_nothing(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _collector(monkeypatch, _router()).run()
        version = _model("Ec2Instance").objects.select_related("entity").get(instance_id=INSTANCE).entity.version
        _collector(monkeypatch, _router()).run()
        assert _model("Ec2Instance").objects.select_related("entity").get(instance_id=INSTANCE).entity.version == version
        counters = _run_counters()
        assert not {aws_mint.STATE_UPDATED, aws_mint.HELD_ELSEWHERE, aws_mint.HOLDER_UNKNOWN} & set(counters)

    def test_an_instance_another_source_changed_keeps_its_state_and_is_counted(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _collector(monkeypatch, _router()).run()
        _another_source_reads(state="stopped", ami_id="ami-from-aws")
        _collector(monkeypatch, _state_router("terminated")).run()
        instance = _model("Ec2Instance").objects.get(instance_id=INSTANCE)
        assert (instance.state, instance.ami_id) == ("stopped", "ami-from-aws")  # the source of record's values stand
        counters = _run_counters()
        assert counters[aws_mint.HELD_ELSEWHERE] == 1 and aws_mint.STATE_UPDATED not in counters

    def test_an_instance_another_source_read_unchanged_keeps_its_state(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        _collector(monkeypatch, _router()).run()
        held = _model("Ec2Instance").objects.get(instance_id=INSTANCE)
        _another_source_reads(state=held.state)  # re-observed, nothing changed: the last change is still Qualys's
        _collector(monkeypatch, _state_router("terminated")).run()
        assert _model("Ec2Instance").objects.get(instance_id=INSTANCE).state == "running"
        assert _run_counters()[aws_mint.HELD_ELSEWHERE] == 1

    def test_an_instance_aws_core_minted_keeps_its_state(self, secrets, monkeypatch: pytest.MonkeyPatch) -> None:
        assert create_node("aws_core__aws_ec2_instance", {"instance_id": INSTANCE, "name": "web-1 (boto)", "state": "running"}).success
        _collector(monkeypatch, _state_router("terminated")).run()
        assert _model("Ec2Instance").objects.get(instance_id=INSTANCE).state == "running"
        counters = _run_counters()
        assert counters.get(aws_mint.HELD_ELSEWHERE, 0) + counters.get(aws_mint.HOLDER_UNKNOWN, 0) == 1
        assert aws_mint.STATE_UPDATED not in counters


class TestTheStateDecision:
    """``mint``'s decision per held instance, against a grid that states who holds it."""

    @staticmethod
    def _grid(qualys: bool | None, state: str = "running") -> Any:
        holding = aws_mint.Holding(version=3, name="i-held", dimensions={"aws.region": "us-east-1"}, state=state, qualys=qualys)

        class Grid(_AllEdges):
            def instance_holdings(self, instance_ids: Any) -> dict[str, Any]:
                return {INSTANCE: holding} if INSTANCE in set(instance_ids) else {}

        return Grid(held={aws_mint.INSTANCE: {(INSTANCE,)}})

    def _mint(self, grid: Any, state: str = "terminated") -> Any:
        return aws_mint.mint([_host_state(state)], grid, network_owner="unknown")

    @pytest.mark.spec("req-qualys-aws-7")
    def test_qualys_holding_sends_the_state_alone_at_the_version_read(self) -> None:
        got = self._mint(self._grid(True))
        (node,) = [n for n in got.nodes if n["entity"]["entity_type"] == aws_mint.INSTANCE]
        assert node["node"] == {"instance_id": INSTANCE, "state": "terminated"}
        assert node["entity"]["entity_expected_version"] == 3
        assert (node["entity"]["name"], node["entity"]["dimensions"]) == ("i-held", {"aws.region": "us-east-1"})
        assert got.counters[aws_mint.STATE_UPDATED] == 1

    @pytest.mark.spec("req-qualys-aws-7")
    @pytest.mark.parametrize(("qualys", "reason"), [(False, aws_mint.HELD_ELSEWHERE), (None, aws_mint.HOLDER_UNKNOWN)])
    def test_another_holder_or_an_unknown_one_is_counted_not_written(self, qualys: bool | None, reason: str) -> None:
        got = self._mint(self._grid(qualys))
        assert not [n for n in got.nodes if n["entity"]["entity_type"] == aws_mint.INSTANCE]
        assert got.counters[reason] == 1 and aws_mint.STATE_UPDATED not in got.counters

    @pytest.mark.spec("req-qualys-aws-7")
    def test_no_reported_state_asks_nothing(self) -> None:
        class Grid(_AllEdges):
            def instance_holdings(self, instance_ids: Any) -> dict[str, Any]:
                raise AssertionError("asked with no state to write")

        host = _host_state(None)
        got = aws_mint.mint([host], Grid(held={aws_mint.INSTANCE: {(INSTANCE,)}}), network_owner="unknown")
        assert not [n for n in got.nodes if n["entity"]["entity_type"] == aws_mint.INSTANCE]


def _host_state(state: str | None) -> dict[str, Any]:
    meta = {k: v for k, v in METADATA.items() if k != "instanceState"}
    if state is not None:
        meta["instanceState"] = state
    return {"host_id": "1001", "cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE, "ec2_metadata": meta, "cloud_tags": None}


class TestObserve:
    def test_only_an_aws_ec2_host_is_read(self) -> None:
        assert aws_mint.observe({"cloud_provider": "AZURE", "cloud_service": "VM", "cloud_resource_id": INSTANCE}) is None
        assert aws_mint.observe({"cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": "not-an-instance"}) is None

    def test_a_malformed_value_is_left_out_not_guessed(self) -> None:
        meta = {**METADATA, "latest/dynamic/instance-identity/document/accountId": "12345", "ownerId": "x",
                "groupId": "sg-0aaa1111 sg-0bbb2222", "groupName": "web db", "vpcId": "vpc-1 vpc-2"}
        seen = aws_mint.observe({"cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE, "ec2_metadata": meta, "cloud_tags": None})
        assert seen["account_id"] is None and seen["vpc_id"] is None and seen["tags"] is None
        # Two groups are both minted, but neither is named: the pairing of several names is not documented.
        assert seen["security_groups"] == ["sg-0aaa1111", "sg-0bbb2222"] and seen["group_names"] == {}

    def test_a_joined_or_misshapen_value_never_becomes_an_id(self) -> None:
        meta = {**METADATA, "groupId": "sg-0aaa1111,sg-0bbb2222", "vpcId": "vpc-0123abcd,vpc-0456cdef", "subnetId": "subnet-xyz",
                "latest/dynamic/instance-identity/document/region": "Virginia"}
        seen = aws_mint.observe({"cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE, "ec2_metadata": meta, "cloud_tags": None})
        assert seen["security_groups"] == ["sg-0aaa1111", "sg-0bbb2222"]  # a comma is a separator, never part of an id
        assert seen["vpc_id"] is None and seen["subnet_id"] is None and seen["region"] is None
        assert aws_mint.observe({"cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": "i-not/hex"}) is None

    def test_the_keys_match_aws_cores_own(self) -> None:
        from tap_grid.registry import get_model_class

        for entity_type, names in aws_mint.KEYS.items():
            assert tuple(get_model_class(entity_type).NATURAL_KEY) == names, entity_type


class TestTheGroupEdge:
    def test_the_group_edge_is_written_when_aws_core_defines_it(self) -> None:
        class Grid:
            def held_keys(self, entity_type: str, keys: Any) -> set[Any]:
                return set()

            def has_edge_type(self, slug: str) -> bool:
                return True

            def default_dimensions(self, entity_type: str) -> dict[str, str]:
                return {}

        host = {"cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE, "ec2_metadata": METADATA, "cloud_tags": None}
        got = aws_mint.mint([host], Grid(), network_owner="unknown")
        uses = [e for e in got.edges if e["edge"]["edge_type"] == aws_mint.USES_SECURITY_GROUP]
        assert [(e["edge"]["from_ref"], e["edge"]["to_ref"]) for e in uses] == [(f"aws:aws_ec2_instance:{INSTANCE}", "aws:aws_security_group:sg-0aaa1111")]
        assert not [e for e in got.edges if e["edge"]["edge_type"] == "BELONGS_TO_ACCOUNT__aws_core"]


class TestTheContract:
    @pytest.mark.spec("req-qualys-aws-1")
    def test_a_tag_without_its_date_does_not_refuse_the_page_but_an_attribute_keeps_its_check(self) -> None:
        from tap_plugin.qualys.parse import PageRefused, parse_detection_page

        page = _page().replace(b"<LAST_SUCCESS_DATE>2026-11-20T00:00:00Z</LAST_SUCCESS_DATE></CLOUD_TAG>", b"</CLOUD_TAG>")
        host = next(h for h in parse_detection_page(page).hosts if h["host_id"] == "1001")
        assert host["cloud_tags"][0] == {"name": "Name", "value": "web-1"}
        # Required children the plugin reads are still checked: a tag with no VALUE refuses the page.
        with pytest.raises(PageRefused, match="CLOUD_TAG lacks required VALUE"):
            parse_detection_page(_page().replace(b"<VALUE>web-1</VALUE>", b"", 1))



class _AllEdges:
    """A grid that holds nothing and defines every edge type."""

    def __init__(self, *, held: dict[str, set[Any]] | None = None, edges: bool = True) -> None:
        self.held, self.edges = held or {}, edges

    def held_keys(self, entity_type: str, keys: Any) -> set[Any]:
        return self.held.get(entity_type, set()) & set(keys)

    def has_edge_type(self, slug: str) -> bool:
        return self.edges

    def default_dimensions(self, entity_type: str) -> dict[str, str]:
        return {}


_TEMPLATE = "lt-0123456789abcdef0"


def _host(**tags: str) -> dict[str, Any]:
    meta = {**METADATA, "latest/dynamic/instance-identity/document/region": "us-east-1"}
    return {"host_id": "1001", "cloud_provider": "AWS", "cloud_service": "EC2", "cloud_resource_id": INSTANCE, "ec2_metadata": meta,
            "cloud_tags": [{"name": k, "value": v} for k, v in tags.items()]}


def _dims(got: Any, entity_type: str) -> dict[str, str]:
    (node,) = [n for n in got.nodes if n["entity"]["entity_type"] == entity_type]
    return node["entity"]["dimensions"]


def _links(got: Any, slug: str) -> list[tuple[str, str]]:
    return [(e["edge"].get("from_ref") or str(e["edge"].get("from_key")), e["edge"].get("to_ref") or str(e["edge"].get("to_key")))
            for e in got.edges if e["edge"]["edge_type"] == slug]


@pytest.mark.spec("req-qualys-aws-4")
class TestTheNetworkOwner:
    NETWORK = (aws_mint.VPC, aws_mint.SUBNET, aws_mint.SECURITY_GROUP)
    HOSTS = ("HOSTS_VPC__aws_core", "HOSTS_SUBNET__aws_core", "HOSTS_SECURITY_GROUP__aws_core")

    def test_unknown_gives_the_network_its_region_alone(self) -> None:
        got = aws_mint.mint([_host()], _AllEdges(), network_owner="unknown")
        for entity_type in self.NETWORK:
            assert _dims(got, entity_type) == {"aws.region": "us-east-1"}
        assert not [e for e in got.edges if e["edge"]["edge_type"] in self.HOSTS]

    def test_instance_account_places_the_network_under_the_instances_footprint(self) -> None:
        got = aws_mint.mint([_host()], _AllEdges(), network_owner="instance_account")
        for entity_type in self.NETWORK:
            assert _dims(got, entity_type) == {"aws.account": "123456789012", "aws.region": "us-east-1"}
        footprint = "aws:aws_account_region:123456789012/us-east-1"
        assert _links(got, "HOSTS_VPC__aws_core") == [(footprint, "aws:aws_vpc:vpc-0123abcd")]
        assert _links(got, "HOSTS_SUBNET__aws_core") == [(footprint, "aws:aws_subnet:subnet-0456efab")]
        assert _links(got, "HOSTS_SECURITY_GROUP__aws_core") == [(footprint, "aws:aws_security_group:sg-0aaa1111")]

    def test_an_interface_gets_the_account_on_the_declaration(self) -> None:
        assets = {"1001": {"interfaces": [{"interface_id": "eni-0123456789abcdef0"}]}}
        assert _dims(aws_mint.mint([_host()], _AllEdges(), assets, network_owner="unknown"), aws_mint.INTERFACE) == {"aws.region": "us-east-1"}
        assert _dims(aws_mint.mint([_host()], _AllEdges(), assets, network_owner="instance_account"), aws_mint.INTERFACE) == {
            "aws.account": "123456789012", "aws.region": "us-east-1"}

    def test_no_hosts_edge_between_two_held_nodes(self) -> None:
        held = {aws_mint.VPC: {("vpc-0123abcd",)}, aws_mint.ACCOUNT_REGION: {("123456789012", "us-east-1")}}
        got = aws_mint.mint([_host()], _AllEdges(held=held), network_owner="instance_account")
        assert not _links(got, "HOSTS_VPC__aws_core")  # both ends are aws_core's: its edge to write
        assert len(_links(got, "HOSTS_SUBNET__aws_core")) == 1  # the subnet was minted, so its edge is ours


@pytest.mark.spec("req-qualys-aws-5")
class TestTheLaunchTemplate:
    def test_the_template_the_tag_names_is_minted_and_linked(self) -> None:
        got = aws_mint.mint([_host(**{"aws:ec2launchtemplate:id": _TEMPLATE, "Name": "web-1"})], _AllEdges(), network_owner="unknown")
        (template,) = [n for n in got.nodes if n["entity"]["entity_type"] == aws_mint.LAUNCH_TEMPLATE]
        assert template["node"] == {"name": _TEMPLATE, "ec2_launch_template_id": _TEMPLATE}
        assert template["entity"]["dimensions"] == {"aws.region": "us-east-1"}
        assert _links(got, aws_mint.LAUNCHED_FROM_LAUNCH_TEMPLATE) == [(f"aws:aws_ec2_instance:{INSTANCE}", f"aws:aws_ec2_launch_template:{_TEMPLATE}")]

    def test_no_edge_without_aws_cores_edge_type(self) -> None:
        got = aws_mint.mint([_host(**{"aws:ec2launchtemplate:id": _TEMPLATE})], _AllEdges(edges=False), network_owner="unknown")
        assert not _links(got, aws_mint.LAUNCHED_FROM_LAUNCH_TEMPLATE)

    @pytest.mark.parametrize("value", ["lt-short", "LT-0123456789ABCDEF0", ""])
    def test_a_malformed_template_id_is_left_out(self, value: str) -> None:
        got = aws_mint.mint([_host(**{"aws:ec2launchtemplate:id": value})], _AllEdges(), network_owner="unknown")
        assert not [n for n in got.nodes if n["entity"]["entity_type"] == aws_mint.LAUNCH_TEMPLATE]

    def test_no_auto_scaling_group_is_minted(self) -> None:
        # Ruled Q58c: aws_core keys a group by an ARN whose UUID no Qualys field carries.
        got = aws_mint.mint([_host(**{"aws:autoscaling:groupName": "web-asg"})], _AllEdges(), network_owner="instance_account")
        assert not [n for n in got.nodes if "autoscaling" in n["entity"]["entity_type"]]
