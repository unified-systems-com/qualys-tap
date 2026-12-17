"""The optional AWS side (req-qualys-aws): aws_core nodes and edges minted from what Qualys reports.

Off unless the envelope sets ``integrations.aws``, and inert without ``aws_core`` installed (George, 2026-11-23,
Q38a, reversing Q2a for this setting). aws_core reads AWS itself and is the source of record, so this writes a
node only where aws_core holds none, and never rewrites one it holds: a GRIFT node write overwrites every field it sends,
so a write of what Qualys knows would replace what aws_core read. WORKAROUND(unified-systems-com/tap#1071): the
check and the write are two steps, so aws_core can create the same node between them and this write then replaces
it, until core has an insert-only write. When aws_core next reads that resource, its own values win.

One field is kept current after the create: an instance's ``state`` (unified-systems-com/qualys-tap#170, George
Q206b). An instance Qualys holds, one whose last change and last observation on the grid were both by a batch of this
plugin, gets the state Qualys now reports, as Qualys reports it; one another source holds keeps its state, and the
run counts it with the reason (:func:`mint`, ``req-qualys-aws-7``). Who holds it is read from the grid's own batch
pointers (``req-grid-entity-batch-pointers``) and the source of those batches, never from an id map. The update names
the version it read (``entity_expected_version``), so a write by another source in between refuses the batch rather
than being overwritten.

What Qualys reports comes from the host's ``CLOUD_RESOURCE_ID`` (provider AWS, service EC2), its ``METADATA/EC2``
attributes, and its ``CLOUD_PROVIDER_TAGS``. The attribute names are the ones a live subscription returned (Q38d);
a value of the wrong shape, or one that names more than one id where one is expected, is left out, never guessed.

Edges are aws_core's own, written only where one end was minted by this run: an edge between two nodes aws_core
holds is aws_core's to write. Which account and region a record is in follows aws_core's rule
(``req-aws-core-account-dimension``): the ``aws.account`` and ``aws.region`` dimensions, never a
``BELONGS_TO_ACCOUNT`` edge, which aws_core writes only for a resource another account owns. The metadata names
the instance's account and never the owner of its VPC, subnet or security groups, which in an AWS RAM shared VPC is
another account. So who owns them is the operator's declaration (``integrations.aws_network_owner``,
req-qualys-aws-4, ruled Q58a): with ``instance_account`` each gets the instance's account and is drawn under its
account-region by aws_core's owner-only ``HOSTS_VPC``, ``HOSTS_SUBNET`` and ``HOSTS_SECURITY_GROUP``, and an interface
gets the account; with ``unknown`` they get the region alone. ``USES_SECURITY_GROUP__aws_core`` and
``LAUNCHED_FROM_LAUNCH_TEMPLATE__aws_core`` are written only where the installed aws_core defines them.

The launch template an instance's ``aws:ec2launchtemplate:id`` tag names (an ``aws:`` tag EC2 stamps and no one can
change) is minted by that id and linked from the instance (ruled Q58b). Auto Scaling groups are not minted: aws_core
keys one by an ARN whose group UUID no Qualys field carries (ruled Q58c).
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

DOC = "latest/dynamic/instance-identity/document/"
META = "latest/meta-data/"

INSTANCE = "aws_core__aws_ec2_instance"
INTERFACE = "aws_core__aws_ec2_network_interface"
VPC = "aws_core__aws_vpc"
SUBNET = "aws_core__aws_subnet"
SECURITY_GROUP = "aws_core__aws_security_group"
ACCOUNT = "aws_core__aws_account"
REGION = "aws_core__aws_region"
ACCOUNT_REGION = "aws_core__aws_account_region"
LAUNCH_TEMPLATE = "aws_core__aws_ec2_launch_template"
#: Every type this module may mint, with its natural-key fields.
KEYS: dict[str, tuple[str, ...]] = {
    INSTANCE: ("instance_id",),
    INTERFACE: ("ec2_network_interface_id",),
    VPC: ("vpc_id",),
    SUBNET: ("subnet_id",),
    SECURITY_GROUP: ("group_id",),
    ACCOUNT: ("account_id",),
    REGION: ("region_code",),
    ACCOUNT_REGION: ("account_id", "region_code"),
    LAUNCH_TEMPLATE: ("ec2_launch_template_id",),
}
TYPES = frozenset(KEYS)

_DIGITS12 = frozenset("0123456789")
#: AWS's id shapes: a prefix and 8 or 17 hex digits. A value of any other shape is left out, never minted.
_AWS_ID = re.compile(r"(i|sg|vpc|subnet|eni)-[0-9a-f]{8}(?:[0-9a-f]{9})?")
_REGION = re.compile(r"[a-z]{2}(?:-gov|-iso[a-z]*)?-[a-z]+-[0-9]{1,2}")
_LAUNCH_TEMPLATE_ID = re.compile(r"lt-[0-9a-f]{17}")
LAUNCH_TEMPLATE_TAG = "aws:ec2launchtemplate:id"


ACCOUNT_DIMENSION = "aws.account"
REGION_DIMENSION = "aws.region"
USES_SECURITY_GROUP = "USES_SECURITY_GROUP__aws_core"
LAUNCHED_FROM_LAUNCH_TEMPLATE = "LAUNCHED_FROM_LAUNCH_TEMPLATE__aws_core"
#: ``integrations.aws_network_owner``: the operator's word that no VPC, subnet or security group is shared into the account.
INSTANCE_ACCOUNT = "instance_account"


#: The batch source every batch this plugin writes declares (``decompose._document``).
BATCH_SOURCE = "tap_plugin.qualys"
#: Why an instance's state was not updated, as the run counts it: another source changed or read the instance last,
#: or the batches that did are no longer on the grid, so who holds it cannot be shown.
HELD_ELSEWHERE = "aws_ec2_instance_state_kept_held_by_another_source"
HOLDER_UNKNOWN = "aws_ec2_instance_state_kept_holder_unknown"
STATE_UPDATED = "aws_ec2_instance_state_updated"


@dataclass(frozen=True)
class Holding:
    """An EC2 instance the grid holds, as the state update reads it.

    ``qualys`` is True when the batch that last changed it and the batch that last observed it were both written by this
    plugin, False when either was another source's, and None when either batch is unknown (no pointer, or the batch
    record is gone): only a holding shown to be this plugin's is updated.
    """

    version: int
    name: str
    dimensions: dict[str, Any]
    state: str | None
    qualys: bool | None


class AwsView(Protocol):
    def held_keys(self, entity_type: str, keys: Iterable[tuple[str, ...]]) -> set[tuple[str, ...]] | None:
        """Of these natural keys, those the grid holds for the type; None when aws_core is not installed."""
        ...

    def has_edge_type(self, slug: str) -> bool:
        """Whether the installed plugins define this edge type (a newer aws_core may add one)."""
        ...

    def default_dimensions(self, entity_type: str) -> dict[str, str]: ...

    def instance_holdings(self, instance_ids: Iterable[str]) -> dict[str, Holding]:
        """Of these ids, the EC2 instances the grid holds, each with who holds it (``req-qualys-aws-7``)."""
        ...


@dataclass
class Minted:
    """What this run adds on the AWS side: nodes to create, edges to write, and the instances that now exist."""

    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    counters: dict[str, int] = field(default_factory=dict)
    #: Instance ids the grid will hold after this run, held or minted, so the host's EC2 link can be written.
    instances: set[str] = field(default_factory=set)
    absent: bool = False


def _value(meta: dict[str, Any], path: str) -> str | None:
    v = meta.get(path)
    return v.strip() if isinstance(v, str) and v.strip() else None


def _ids(text: str | None, prefix: str) -> list[str]:
    """Ids of one kind in a metadata value, split on commas and whitespace; only tokens of AWS's id shape count."""
    if not text:
        return []
    return sorted({part for part in re.split(r"[\s,]+", text) if part.startswith(prefix) and _AWS_ID.fullmatch(part)})


def _account(value: str | None) -> str | None:
    return value if value and len(value) == 12 and set(value) <= _DIGITS12 else None


def _ref(entity_type: str, key: tuple[str, ...]) -> str:
    return f"aws:{entity_type.split('__')[1]}:{'/'.join(key)}"


def _id(meta: dict[str, Any], prefix: str, *paths: str) -> str | None:
    for path in paths:
        found = _ids(_value(meta, path), prefix)
        if len(found) == 1:
            return found[0]
    return None


def observe(host: dict[str, Any]) -> dict[str, Any] | None:
    """What one Qualys host says about its EC2 instance and network, or None when it is not an AWS EC2 host.

    Names as Qualys returns them from a live subscription (field report, 2026-11-23, Q38d): the instance identity
    document under ``latest/dynamic/instance-identity/document/``, a few ``latest/meta-data/`` paths, and flat EC2
    API names (``vpcId``, ``subnetId``, ``groupId``, ``groupName``, ``ownerId``, ``instanceState``). No network
    interface id and no availability-zone id is returned, so neither is minted.
    """
    instance = host.get("cloud_resource_id")
    if not (host.get("cloud_provider") == "AWS" and host.get("cloud_service") == "EC2" and isinstance(instance, str)
            and instance.startswith("i-") and _AWS_ID.fullmatch(instance)):
        return None
    meta = host.get("ec2_metadata") or {}
    region = _value(meta, DOC + "region")
    groups = _ids(_value(meta, "groupId"), "sg-")
    names = (_value(meta, "groupName") or "").split()
    tags = host.get("cloud_tags")
    return {
        "host_id": host.get("host_id"),
        "instance_id": instance,
        "account_id": _account(_value(meta, DOC + "accountId")) or _account(_value(meta, "ownerId")),
        "region": region if region and _REGION.fullmatch(region) else None,
        "zone_name": _value(meta, DOC + "availabilityZone"),
        "ami_id": _value(meta, DOC + "imageId") or _value(meta, META + "ami-id"),
        "instance_type": _value(meta, DOC + "instanceType") or _value(meta, META + "instance-type"),
        "private_ip": _value(meta, DOC + "privateIp") or _value(meta, META + "local-ipv4"),
        "public_ip": _value(meta, META + "public-ipv4"),
        "state": _value(meta, "instanceState"),
        "vpc_id": _id(meta, "vpc-", "vpcId"),
        "subnet_id": _id(meta, "subnet-", "subnetId"),
        "security_groups": groups,
        # A group's name is paired with its id only when the host reports exactly one of each: the order of
        # several is not documented, and a wrong pairing would name the wrong group.
        "group_names": {groups[0]: names[0]} if len(groups) == 1 and len(names) == 1 else {},
        # aws_core's shape: {Key: Value}; a tag with no name cannot be a key and is left out.
        "tags": None if tags is None else {t["name"]: t.get("value") or "" for t in tags if t.get("name")},
    }


def mint(hosts: Iterable[dict[str, Any]], grid: AwsView, assets: dict[str, dict[str, Any]] | None = None, *, network_owner: str) -> Minted:
    """Every aws_core node and edge the hosts justify that the grid lacks (req-qualys-aws).

    ``assets``, the host asset search's records by Qualys host id (req-qualys-host-assets), adds each host's network
    interfaces whose ``interfaceId`` is an ENI id, ``ATTACHED_TO_INSTANCE`` the host's instance.
    """
    assets = assets or {}
    out = Minted()
    seen = [o for h in hosts if (o := observe(h)) is not None]
    if not seen:
        return out
    wanted: dict[str, dict[tuple[str, ...], dict[str, Any]]] = {t: {} for t in KEYS}
    dims: dict[str, dict[tuple[str, ...], dict[str, str]]] = {t: {} for t in KEYS}
    links: set[tuple[str, str, tuple[str, ...], str, tuple[str, ...]]] = set()
    group_edges = grid.has_edge_type(USES_SECURITY_GROUP)
    template_edges = grid.has_edge_type(LAUNCHED_FROM_LAUNCH_TEMPLATE)
    declared_owner = network_owner == INSTANCE_ACCOUNT

    def want(entity_type: str, key: tuple[str, ...], fields: dict[str, Any], where: dict[str, str | None]) -> None:
        held = wanted[entity_type].setdefault(key, {})
        for name, value in fields.items():
            if value is not None and held.get(name) is None:
                held[name] = value  # first report wins; a later host never blanks what an earlier one gave
        stamped = dims[entity_type].setdefault(key, {})
        for name, value in where.items():
            if value is not None:
                stamped.setdefault(name, value)

    def link(slug: str, a_type: str, a: tuple[str, ...], b_type: str, b: tuple[str, ...]) -> None:
        links.add((slug, a_type, a, b_type, b))

    for o in seen:
        iid = (o["instance_id"],)
        acct, region = o["account_id"], o["region"]
        owned = {ACCOUNT_DIMENSION: acct, REGION_DIMENSION: region}
        regional = {REGION_DIMENSION: region}
        # The network's account only on the operator's declaration (req-qualys-aws-4); otherwise the region alone.
        network = owned if declared_owner else regional
        footprint = (acct, region) if acct and region and declared_owner else None
        want(INSTANCE, iid, {"name": o["instance_id"], "instance_id": o["instance_id"], "ec2_type": o["instance_type"], "ami_id": o["ami_id"],
                             "private_ip": o["private_ip"], "public_ip": o["public_ip"], "state": o["state"], "tags": o["tags"]}, owned)
        if acct:
            want(ACCOUNT, (acct,), {"name": acct, "account_id": acct}, {ACCOUNT_DIMENSION: acct})
        if region:
            want(REGION, (region,), {"name": region, "region_code": region}, {})
        if acct and region:
            want(ACCOUNT_REGION, (acct, region), {"name": f"{acct}/{region}", "account_id": acct, "region_code": region}, owned)
            link("HOSTS_EC2_INSTANCE__aws_core", ACCOUNT_REGION, (acct, region), INSTANCE, iid)
        vpc = (o["vpc_id"],) if o["vpc_id"] else None
        if vpc:
            want(VPC, vpc, {"name": o["vpc_id"], "vpc_id": o["vpc_id"]}, network)
            if footprint:
                link("HOSTS_VPC__aws_core", ACCOUNT_REGION, footprint, VPC, vpc)
        if o["subnet_id"]:
            subnet = (o["subnet_id"],)
            want(SUBNET, subnet, {"name": o["subnet_id"], "subnet_id": o["subnet_id"], "availability_zone": o["zone_name"]}, network)
            link("RESIDES_IN_SUBNET__aws_core", INSTANCE, iid, SUBNET, subnet)
            if vpc:
                link("PARTITIONED_INTO_SUBNET__aws_core", VPC, vpc, SUBNET, subnet)
            if footprint:
                link("HOSTS_SUBNET__aws_core", ACCOUNT_REGION, footprint, SUBNET, subnet)
        for iface in (assets.get(o["host_id"] or "") or {}).get("interfaces") or []:
            eni = iface.get("interface_id")
            if isinstance(eni, str) and eni.startswith("eni-") and _AWS_ID.fullmatch(eni):
                want(INTERFACE, (eni,), {"name": eni, "ec2_network_interface_id": eni}, network)
                link("ATTACHED_TO_INSTANCE__aws_core", INTERFACE, (eni,), INSTANCE, iid)
        template = (o["tags"] or {}).get(LAUNCH_TEMPLATE_TAG)
        if isinstance(template, str) and _LAUNCH_TEMPLATE_ID.fullmatch(template):
            want(LAUNCH_TEMPLATE, (template,), {"name": template, "ec2_launch_template_id": template}, regional)
            if template_edges:
                link(LAUNCHED_FROM_LAUNCH_TEMPLATE, INSTANCE, iid, LAUNCH_TEMPLATE, (template,))
        for sg in o["security_groups"]:
            want(SECURITY_GROUP, (sg,), {"name": o["group_names"].get(sg) or sg, "group_id": sg}, network)
            if footprint:
                link("HOSTS_SECURITY_GROUP__aws_core", ACCOUNT_REGION, footprint, SECURITY_GROUP, (sg,))
            if vpc:
                link("RESIDES_IN_VPC__aws_core", SECURITY_GROUP, (sg,), VPC, vpc)
            if group_edges:
                link(USES_SECURITY_GROUP, INSTANCE, iid, SECURITY_GROUP, (sg,))

    held: dict[str, set[tuple[str, ...]]] = {}
    for entity_type, keys in wanted.items():
        found = grid.held_keys(entity_type, keys)
        if found is None:
            out.absent = True
            return Minted(absent=True)
        held[entity_type] = found
    out.nodes.extend(_state_updates(wanted[INSTANCE], held[INSTANCE], grid, out.counters))
    minted: dict[str, set[tuple[str, ...]]] = {t: set() for t in KEYS}
    for entity_type, keys in wanted.items():
        defaults = grid.default_dimensions(entity_type)
        for key, fields in sorted(keys.items()):
            if key in held[entity_type]:
                out.counters[f"aws_{entity_type.split('__aws_')[1]}_held"] = out.counters.get(f"aws_{entity_type.split('__aws_')[1]}_held", 0) + 1
                continue
            minted[entity_type].add(key)
            out.nodes.append({"entity": {"ref": _ref(entity_type, key), "entity_type": entity_type, "name": str(fields.get("name") or "/".join(key))[:255],
                                         "dimensions": {**defaults, **dims[entity_type].get(key, {})}},
                              "node": fields})
            name = f"aws_{entity_type.split('__aws_')[1]}_created"
            out.counters[name] = out.counters.get(name, 0) + 1
    out.instances = {k[0] for k in wanted[INSTANCE]}

    def end(entity_type: str, key: tuple[str, ...], side: str) -> dict[str, Any]:
        if key in minted[entity_type]:
            return {f"{side}_ref": _ref(entity_type, key)}
        return {f"{side}_key": {"entity_type": entity_type, "key": dict(zip(KEYS[entity_type], key, strict=True))}}

    for slug, a_type, a, b_type, b in sorted(links):
        if a not in minted[a_type] and b not in minted[b_type]:
            continue  # both held: aws_core's edge to write, not ours
        ref = f"e-aws-{slug}-{'/'.join(a)}-{'/'.join(b)}"
        out.edges.append({"entity": {"ref": ref, "entity_type": "edge", "name": slug, "dimensions": {}},
                          "edge": {**end(a_type, a, "from"), **end(b_type, b, "to"), "edge_type": slug, "properties": {}}})
        out.counters["aws_edges"] = out.counters.get("aws_edges", 0) + 1
    return out


def _state_updates(wanted: dict[tuple[str, ...], dict[str, Any]], held: set[tuple[str, ...]], grid: AwsView,
                   counters: dict[str, int]) -> list[dict[str, Any]]:
    """The state Qualys now reports, written to each held instance this plugin holds whose state differs (#170).

    An instance another source holds keeps its state, and so does one whose holder cannot be shown; each is counted
    with its reason. A held instance whose state is already the one reported, or for which Qualys reports none, is
    neither written nor counted: nothing was kept from it. Only ``state`` and the instance's key are sent: a node
    write keeps the fields it is not sent, and the envelope restates the held name and dimensions, which it is
    authoritative for. ``entity_expected_version`` makes a change by another source since the read refuse the batch.
    """
    reported = {key[0]: fields["state"] for key, fields in wanted.items() if key in held and fields.get("state") is not None}
    if not reported:
        return []
    holdings = grid.instance_holdings(reported)
    nodes = []
    for iid, state in sorted(reported.items()):
        holding = holdings.get(iid)
        if holding is None or holding.state == state:
            continue
        if not holding.qualys:
            reason = HOLDER_UNKNOWN if holding.qualys is None else HELD_ELSEWHERE
            counters[reason] = counters.get(reason, 0) + 1
            continue
        nodes.append({"entity": {"ref": _ref(INSTANCE, (iid,)), "entity_type": INSTANCE, "name": holding.name,
                                 "dimensions": holding.dimensions, "entity_expected_version": holding.version},
                      "node": {"instance_id": iid, "state": state}})
        counters[STATE_UPDATED] = counters.get(STATE_UPDATED, 0) + 1
    return nodes
