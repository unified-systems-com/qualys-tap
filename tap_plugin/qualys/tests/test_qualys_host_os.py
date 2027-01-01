"""The shared host's operating system (req-qualys-host-os, QLY-12, qualys-tap#176).

Host 1001 in the EC2 fixture reports ``Ubuntu 22.04.4 LTS``; the grid tests swap that text for the case at hand and
load the archive through ``manage.py qualys_load``.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models  # trigger model registration
import tap_plugin.computing_core.models  # trigger model registration
from tap_grid.batch import create_batch
from tap_grid.caller_context import (
    CallerContext,
    get_caller_context,
    set_caller_context,
)
from tap_grid.grift.importer import grift_import
from tap_grid.models import Edge
from tap_grid.reconcile import RUN_CONFIG_KEY, _apply_edge_authority, run_config
from tap_grid.registry import get_model_class
from tap_grid.services import create_node
from tap_plugin.computing_core.operating_system_identity import (
    OPERATING_SYSTEM_VERSION_UNKNOWN,
)

import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from tap_plugin.qualys import shared_host
from tap_plugin.qualys.decompose import COMPLETE, Run, decompose, documents
from tap_plugin.qualys.identity import subscription_key
from tap_plugin.qualys.models import QualysScanRun
from tap_plugin.qualys.operating_system import Reading, read
from tap_plugin.qualys.parse import parse_detection_page
from tap_plugin.qualys.store import GridStore
from tap_plugin.qualys.tests.test_qualys_collector import _fixture
from tap_plugin.qualys.tests.test_qualys_load import _load, make_archive
from tap_plugin.qualys.tests.test_qualys_reference_claims import _whole_kb

FIXTURE_OS = b"Ubuntu 22.04.4 LTS"
READ_AT = b"2026-11-20T18:00:00Z"
#: The subscription ``qualys_load --instance-name acme`` lands on.
KEY = subscription_key("acme")


class TestTheReading:
    @pytest.mark.spec("req-qualys-host-os-1")
    @pytest.mark.parametrize(
        ("text", "key"),
        [
            ("Amazon Linux 2023", ("amzn", "2023", "")),
            ("Amazon Linux 2023.6.20241111", ("amzn", "2023", "")),
            ("Amazon Linux 2", ("amzn", "2", "")),
            ("Amazon Linux release 2 (Karoo)", ("amzn", "2", "")),
            ("Amazon Linux AMI 2018.03", ("amzn", "2018.03", "")),
            ("Ubuntu 22.04.4 LTS", ("ubuntu", "22.04", "")),
            ("Ubuntu 24.04", ("ubuntu", "24.04", "")),
            ("Debian GNU/Linux 12.5", ("debian", "12", "")),
            ("Red Hat Enterprise Linux Server release 7.9 (Maipo)", ("rhel", "7.9", "")),
            ("Red Hat Enterprise Linux 8.6", ("rhel", "8.6", "")),
            ("CentOS Linux 7.9.2009", ("centos", "7", "")),
            ("Rocky Linux 9.3", ("rocky", "9.3", "")),
            ("AlmaLinux 9.3", ("almalinux", "9.3", "")),
            ("Oracle Linux 8.9", ("ol", "8.9", "")),
            ("SUSE Linux Enterprise Server 15 SP5", ("sles", "15.5", "")),
            ("openSUSE Leap 15.5", ("opensuse-leap", "15.5", "")),
        ],
    )
    def test_a_named_release_is_keyed_as_os_release_spells_it(self, text: str, key: tuple[str, str, str]) -> None:
        assert read(text).key == key

    @pytest.mark.spec("req-qualys-host-os-4")
    @pytest.mark.parametrize(
        ("text", "os_id"),
        [
            ("Red Hat Enterprise Linux 9", "rhel"),  # a major alone: VERSION_ID would be 9.x
            ("SUSE Linux Enterprise Server 15", "sles"),  # the GA, or a service pack not printed
            ("openSUSE Tumbleweed", "opensuse-tumbleweed"),  # rolling: no VERSION_ID names a release
            ("Ubuntu", "ubuntu"),
            ("Amazon Linux", "amzn"),
        ],
    )
    def test_a_distribution_without_its_version_is_keyed_version_unknown(self, text: str, os_id: str) -> None:
        assert read(text) == Reading(os_id, None)
        assert read(text).key == (os_id, OPERATING_SYSTEM_VERSION_UNKNOWN, "")

    @pytest.mark.spec("req-qualys-host-os-3")
    @pytest.mark.parametrize("text", ["Windows Server 2019", "Red Hat Enterprise Linux / CentOS 7", "", None, 7])
    def test_no_distribution_or_two_is_no_operating_system(self, text: Any) -> None:
        assert read(text) == Reading(None, None)
        assert read(text).key is None


def _page(os_name: bytes, read_at: bytes = READ_AT) -> bytes:
    body = _fixture("hld-ec2-assembled.xml")
    assert body.count(FIXTURE_OS) == 1
    return body.replace(FIXTURE_OS, os_name).replace(READ_AT, read_at)


def _system(key: tuple[str, str, str]) -> Any:
    return get_model_class(shared_host.OS_TYPE).find_existing(os_id=key[0], version_id=key[1], build_id=key[2])


def _runs() -> list[tuple[str, str]]:
    """Each live RUNS_OPERATING_SYSTEM edge, as (os_id, version_id) of the system it reaches."""
    systems = {s.entity_id: (s.os_id, s.version_id) for s in get_model_class(shared_host.OS_TYPE).objects.all()}
    return sorted(
        systems[e.to_entity_id]
        for e in Edge.objects.filter(edge_type=shared_host.RUNS_OS, spine_deleted_at__isnull=True)
    )


def _two_runs(first: bytes, second: bytes) -> None:
    """Two complete reads of host 1001 reporting each ``OS`` in turn, the second's claims applied as core's reconcile
    applies them on an armed Collector (``tap_grid/reconcile.py:_apply_edge_authority``), as
    ``test_qualys_reference_claims.py`` does."""
    for hour, os_name in ((18, first), (19, second)):
        at = datetime(2026, 12, 11, hour, tzinfo=UTC)
        run = _run(at)
        lifecycle = create_batch(
            source="t:run",
            name="run",
            description="a qualys run",
            metadata={RUN_CONFIG_KEY: run_config(authority_off="configuration", budget=0, collector="qualys")},
        )
        prior = get_caller_context()
        set_caller_context(CallerContext(user=prior.user if prior else None, batch_id=str(lifecycle.entity_id)))
        try:
            produced = {str(lifecycle.entity_id)}
            for doc in documents(decompose(run, [parse_detection_page(_page(os_name))], _whole_kb(), GridStore()), run):
                imported = grift_import(doc)
                assert not imported.errors, imported.errors
                produced |= {str(b.batch_entity_id) for b in imported.imported_batches}
            if hour == 19:
                _apply_edge_authority(lifecycle, produced_batches=produced)
        finally:
            set_caller_context(prior)


def _run(at: datetime = datetime(2026, 12, 11, 18, tzinfo=UTC)) -> Run:
    return Run(
        api_host="https://qualysapi.qg2.apps.qualys.com",
        instance_name="acme",
        source="file",
        read_kind=COMPLETE,
        started_at=at,
        read_at=at,
        applied_filter={},
    )


def _counters() -> dict[str, int]:
    return QualysScanRun.objects.filter(subscription_key=KEY).latest("started_at").counters


@pytest.mark.django_db
class TestOnTheGrid:
    @pytest.mark.spec("req-qualys-host-os-1")
    def test_the_host_runs_the_release_it_reports(self, tmp_path: Path) -> None:
        """V1: the key fedramp_20x_vdr maps to the stream amzn2023."""
        _load(make_archive(tmp_path, pages=[_page(b"Amazon Linux 2023")]))
        assert _runs() == [("amzn", "2023")]
        assert _counters()["operating_systems_created"] == 1

    @pytest.mark.spec("req-qualys-host-os-2")
    def test_an_in_place_upgrade_replaces_the_operating_system(self) -> None:
        """V3: the next read's release replaces the last; the host never runs both."""
        _two_runs(b"Amazon Linux 2", b"Amazon Linux 2023")
        assert _runs() == [("amzn", "2023")]
        assert _system(("amzn", "2", "")) is not None  # only the edge ends; the release stays for any host still on it

    @pytest.mark.spec("req-qualys-host-os-2")
    @pytest.mark.spec("req-qualys-host-os-4")
    def test_a_version_read_later_replaces_the_unknown_one(self) -> None:
        _two_runs(b"Amazon Linux", b"Amazon Linux 2023")
        assert _runs() == [("amzn", "2023")]

    @pytest.mark.spec("req-qualys-host-os-4")
    def test_the_latest_observation_wins_when_the_version_goes_unread(self) -> None:
        """George, Q245 b: a release once read and now not is the version unknown, not the stale release."""
        _two_runs(b"Amazon Linux 2", b"Amazon Linux")
        assert _runs() == [("amzn", OPERATING_SYSTEM_VERSION_UNKNOWN)]

    @pytest.mark.spec("req-qualys-host-os-2")
    def test_an_os_this_run_could_not_name_retires_nothing(self) -> None:
        _two_runs(b"Amazon Linux 2", b"Windows Server 2019")
        assert _runs() == [("amzn", "2")]

    @pytest.mark.spec("req-qualys-host-os-2")
    def test_the_claim_is_complete_and_rides_with_its_edge_never_sent(self) -> None:
        result = decompose(_run(), [parse_detection_page(_page(b"Amazon Linux 2023"))], _whole_kb(), GridStore())
        (claim,) = [c for c in result.authority if c["edge_type"] == shared_host.RUNS_OS]
        assert (claim["direction"], claim["read"]) == ("outbound", "complete")
        (doc,) = [
            d
            for d in documents(result, _run())
            if any(e["edge"]["edge_type"] == shared_host.RUNS_OS for b in d["batches"] for e in b["edges"])
        ]
        sent = [
            c
            for b in doc["batches"]
            for c in b.get("edge_cases", {}).get("authority", [])
            if c["edge_type"] == shared_host.RUNS_OS
        ]
        assert sent and all(shared_host.RIDES_WITH not in c for c in sent)

    @pytest.mark.spec("req-qualys-host-os-3")
    def test_an_os_with_no_distribution_is_counted_not_written(self, tmp_path: Path) -> None:
        _load(make_archive(tmp_path, pages=[_page(b"Windows Server 2019")]))
        assert _runs() == []
        assert not get_model_class(shared_host.OS_TYPE).objects.exists()
        assert _counters()["hosts_os_unplaced"] == 1

    @pytest.mark.spec("req-qualys-host-os-4")
    def test_a_distribution_without_its_version_runs_the_version_unknown(self, tmp_path: Path) -> None:
        """V2: recorded without inventing a version, and visibly not "reports none"."""
        _load(make_archive(tmp_path, pages=[_page(b"Red Hat Enterprise Linux 9")]))
        assert _runs() == [("rhel", OPERATING_SYSTEM_VERSION_UNKNOWN)]
        assert _system(("rhel", "", "")) is None
        assert _counters()["hosts_os_version_unread"] == 1

    @pytest.mark.spec("req-qualys-host-os-1")
    def test_a_held_operating_system_is_linked_and_never_rewritten(self, tmp_path: Path) -> None:
        held = create_node(
            shared_host.OS_TYPE,
            {"os_id": "ubuntu", "version_id": "22.04", "build_id": "", "name": "Ubuntu 22.04.4 LTS (sbom)"},
        )
        assert held.success, held
        _load(make_archive(tmp_path))
        assert get_model_class(shared_host.OS_TYPE).objects.count() == 1
        assert _system(("ubuntu", "22.04", "")).name == "Ubuntu 22.04.4 LTS (sbom)"
        assert _runs() == [("ubuntu", "22.04")]
        assert "operating_systems_created" not in _counters()
