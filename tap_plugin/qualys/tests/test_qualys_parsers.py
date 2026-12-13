"""Result parsers (req-qualys-parsers, req-qualys-package-link-1 groundwork).

The fixture is documented, not observed (req-qualys-parsers-4): this plugin is built blind, so a parser here
does not reach Implemented on it.
"""

import importlib
import types
from pathlib import Path

import pytest

from tap_plugin.computing_core.package_identity import distro_problem
from tap_plugin.qualys import parsers
from tap_plugin.qualys.parsers import package_table

FIXTURES = Path(__file__).resolve().parent / "fixtures"
DEBIAN = "Debian GNU/Linux 12"


def _fixture(name: str) -> str:
    first, _, body = (FIXTURES / name).read_text().partition("\n")
    assert first.startswith("# fixture-evidence: ")
    return body


def _parse(results: str | None, os_name: str | None = DEBIAN, qid: str = "6666666") -> parsers.Parsed:
    return parsers.parse({"qid": qid, "results": results, "os": os_name})


class TestRegistry:
    def test_every_registered_parser_has_a_fixture_with_evidence(self) -> None:
        for name in parsers.REGISTERED:
            module = name.split("/")[0]
            text = (FIXTURES / f"{module}.txt").read_text()
            assert text.startswith("# fixture-evidence: documented (") or text.startswith("# fixture-evidence: observed (")

    def test_registered_carries_its_version(self) -> None:
        assert set(parsers.REGISTERED) == {f"package_table/{package_table.PARSER_VERSION}"}

    def test_a_qid_claimed_twice_is_refused(self) -> None:
        one = types.ModuleType("tap_plugin.qualys.parsers.one")
        two = types.ModuleType("tap_plugin.qualys.parsers.two")
        for module in (one, two):
            module.PARSER_VERSION = "1"
            module.QIDS = ("38170",)
            module.parse = lambda detection: []
        with pytest.raises(ImportError, match="claimed twice"):
            parsers._register((one, two))

    def test_a_listed_qid_wins_over_a_header_match(self, monkeypatch: pytest.MonkeyPatch) -> None:
        claimed = types.ModuleType("tap_plugin.qualys.parsers.claimed")
        claimed.PARSER_VERSION = "7"
        claimed.parse = lambda detection: []
        monkeypatch.setitem(parsers._BY_QID, "6666666", claimed)
        got = _parse(_fixture("package_table.txt"))
        assert (got.state, got.parser_version, got.observations) == ("parsed", "claimed/7", ())

    def test_parsers_are_pure(self) -> None:
        source = Path(package_table.__file__).read_text()
        for forbidden in ("import requests", "import socket", "open(", "django"):
            assert forbidden not in source


class TestFourStates:
    def test_parsed(self) -> None:
        got = _parse(_fixture("package_table.txt"))
        assert got.state == "parsed" and got.parser_version == "package_table/3" and len(got.observations) == 2

    @pytest.mark.parametrize("results", [None, "", "Vulnerable registry key found\tHKLM\\Software\\X", "Packages:\nfoo 1.0"])
    def test_no_parser_is_not_no_package(self, results: str | None) -> None:
        got = _parse(results)
        assert (got.state, got.parser_version, got.observations) == ("no_parser", None, ())

    def test_parser_failed(self) -> None:
        got = _parse("Package\tInstalled Version\tRequired Version\nnot a row")
        assert got.state == "parser_failed" and got.parser_version == "package_table/3" and "no package row" in got.failure

    def test_not_applicable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(parsers, "NOT_APPLICABLE", {"45038": "an information-gathering QID"})
        assert _parse(_fixture("package_table.txt"), qid="45038").state == "not_applicable"


class TestPackageTable:
    def test_rows_and_evidence(self) -> None:
        text = _fixture("package_table.txt")
        first, second = _parse(text).observations
        assert (first.ecosystem, first.name, first.installed_version, first.required_version) == ("deb", "webkit2gtk", "2.44.2-1~deb12u1", "2.44.3-1~deb12u1")
        assert first.mapping_unambiguous and second.name == "libjavascriptcoregtk-4.1-0"
        # Evidence is the exact line, and the text it came from is untouched.
        assert first.evidence == "webkit2gtk\t2.44.2-1~deb12u1\t2.44.3-1~deb12u1" and first.evidence in text.split("\n")

    @pytest.mark.parametrize(
        "header",
        [
            "Package\tInstalled Version\tRequired Version",
            "Package\tInstalled_Version\tRequired_Version",
            '#table cols="3"\nPackage\tInstalled_Version\tRequired_Version',
        ],
    )
    def test_header_variants(self, header: str) -> None:
        got = _parse(f"{header}\nopenssl\t3.0.11-1~deb12u1\t3.0.11-1~deb12u2")
        assert got.state == "parsed" and got.observations[0].name == "openssl"

    def test_trailing_lines_tolerated(self) -> None:
        got = _parse("Package\tInstalled Version\tRequired Version\ncurl\t7.88.1-10\t7.88.1-11\nSee the vendor advisory.\nzlib\t1\t2")
        assert [o.name for o in got.observations] == ["curl"]

    def test_crlf(self) -> None:
        got = _parse("Package\tInstalled Version\tRequired Version\r\ncurl\t7.88.1-10\t7.88.1-11\r\n")
        assert got.observations[0].installed_version == "7.88.1-10"

    def test_empty_required_version_is_null(self) -> None:
        assert _parse("Package\tInstalled Version\tRequired Version\ncurl\t7.88.1-10\t").observations[0].required_version is None

    @pytest.mark.spec("req-qualys-parsers-7")
    @pytest.mark.parametrize(
        ("os_name", "ecosystem", "distro"),
        [
            ("Debian GNU/Linux 12", "deb", "debian"),
            ("Ubuntu 22.04", "deb", "ubuntu"),
            ("Amazon Linux 2023", "rpm", "amzn"),
            ("Amazon Linux 2", "rpm", "amzn"),
            ("Red Hat Enterprise Linux 9.3", "rpm", "rhel"),
            ("RHEL 8", "rpm", "rhel"),
            ("Oracle Linux 9", "rpm", "ol"),
            ("CentOS Stream 9", "rpm", "centos"),
            ("Fedora 39", "rpm", "fedora"),
            ("Rocky Linux 9.3", "rpm", "rocky"),
            ("AlmaLinux 9.3", "rpm", "almalinux"),
            ("Alma Linux 8", "rpm", "almalinux"),
            ("SUSE Linux Enterprise Server 15", "rpm", "sles"),
            ("SLES 15 SP5", "rpm", "sles"),
            ("openSUSE Leap 15.5", "rpm", "opensuse-leap"),
            ("openSUSE Tumbleweed", "rpm", "opensuse-tumbleweed"),
            # A distribution not named, or two named: the package type is still read, the distro is not.
            ("openSUSE 15", "rpm", None),
            ("SUSE Linux 11", "rpm", None),
            ("Red Hat Enterprise Linux 7 (CentOS)", "rpm", None),
            ("Ubuntu on Debian", "deb", None),
            ("Windows Server 2022", None, None),
            ("macOS 14", None, None),
            (None, None, None),
        ],
    )
    def test_ecosystem_and_distro_from_os(self, os_name: str | None, ecosystem: str | None, distro: str | None) -> None:
        (only,) = _parse("Package\tInstalled Version\tRequired Version\ncurl\t8.5.0-1\t8.5.0-2", os_name).observations
        assert (only.ecosystem, only.distro) == (ecosystem, distro)
        assert only.mapping_unambiguous is (distro is not None)

    @pytest.mark.spec("req-qualys-parsers-7")
    def test_every_distro_written_is_one_computing_core_accepts(self) -> None:
        for _, ecosystem, distro in package_table._DISTROS:
            assert distro_problem(ecosystem, distro) is None, distro

    def test_a_dpkg_epoch_is_ambiguous(self) -> None:
        (only,) = _parse("Package\tInstalled Version\tRequired Version\npkg\t1:2.38.1-5+deb12u1\tz", DEBIAN).observations
        assert only.installed_version == "1:2.38.1-5+deb12u1" and not only.mapping_unambiguous

    @pytest.mark.spec("req-qualys-parsers-6")
    @pytest.mark.parametrize(
        ("version", "package_version"),
        [("6.1.176-221.360.amzn2023.x86_64", "6.1.176-221.360.amzn2023"), ("2024a-1.amzn2023.noarch", "2024a-1.amzn2023"), ("8.5.0-1.el9.aarch64", "8.5.0-1.el9"), ("8.5.0-1.el9", "8.5.0-1.el9")],
    )
    def test_an_rpm_architecture_is_spelling_not_identity(self, version: str, package_version: str) -> None:
        # Qualys writes every installed RPM with its architecture; computing_core keeps architecture out of identity.
        (only,) = _parse(f"Package\tInstalled Version\tRequired Version\nkernel\t{version}\t6.1.176-221.367.amzn2023", "Amazon Linux 2023").observations
        assert only.installed_version == version  # the raw string stays as evidence
        assert only.mapping_unambiguous and package_table.package_version("rpm", version) == package_version

    @pytest.mark.spec("req-qualys-parsers-6")
    def test_an_architecture_alone_names_no_version(self) -> None:
        (only,) = _parse("Package\tInstalled Version\tRequired Version\npkg\t.x86_64\tz", "Amazon Linux 2023").observations
        assert not only.mapping_unambiguous

    @pytest.mark.spec("req-qualys-parsers-6")
    @pytest.mark.parametrize(
        ("version", "stripped"),
        [("1.0-1.x86_64.x86_64", "1.0-1.x86_64"), ("1.0.x86_64-1", "1.0.x86_64-1"), ("1.0-1.x86_64\n", "1.0-1.x86_64\n"), ("1.0-1_x86_64", "1.0-1_x86_64")],
    )
    def test_only_one_trailing_dotted_token_is_removed(self, version: str, stripped: str) -> None:
        # The pattern is a stripper now, not only a detector (PR #118 review): one token, at the very end, with its dot.
        assert package_table.without_arch("rpm", version) == stripped

    @pytest.mark.spec("req-qualys-parsers-6")
    def test_the_token_is_removed_only_for_rpm(self) -> None:
        assert package_table.package_version("deb", "1.0-1.x86_64") == "1.0-1.x86_64"
        assert package_table.without_arch("rpm", "6.1.176-221.367.amzn2023.x86_64") == "6.1.176-221.367.amzn2023"


def test_registry_import_is_stable() -> None:
    # Re-importing builds the same registry: claims are checked at import, not lazily.
    assert set(importlib.reload(parsers).REGISTERED) == {"package_table/3"}
