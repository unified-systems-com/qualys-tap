"""Qualys's package table: ``Package`` / ``Installed Version`` / ``Required Version`` (req-qualys-parsers-5).

A package QID's result text is a table whose first row is that header, columns separated by tabs and rows by
newlines. Two variants are read as well: an underscored header (``Installed_Version``, ``Required_Version``)
and a ``#table`` line before the header, both seen in Qualys's own outputs and handled by Elastic's pipeline.
Rows after the table that are not package rows are tolerated and ignored.

The ecosystem and the distribution come from the host's ``OS``, by one rule (``platform_of``): Debian or Ubuntu
gives ``deb``, an RPM-based distribution ``rpm``, and the distribution is its os-release ID, computing_core's
convention for a package's ``distro`` (``amzn``, ``rhel``; George, Q95). An ``OS`` this module cannot place leaves
both null, and one that names no single distribution (a bare ``openSUSE``) leaves the distro null; either way the
mapping is ambiguous. Versions are
kept exactly as printed. Where a dpkg epoch (``1:2.3-4``) or an RPM architecture suffix makes the
``computing_core`` version uncertain, the mapping is ambiguous: no package is linked on a guess.
"""

import re
from collections.abc import Mapping
from typing import Any

from tap_plugin.computing_core.package_identity import distro_problem
from tap_plugin.qualys.parsers import PackageObservation, ParserFailed

PARSER_VERSION = "3"

_HEADER = ("package", "installed version", "required version")
#: How an ``OS`` names its distribution: the pattern, the package type, and the os-release ID computing_core keys a
#: package's ``distro`` by (req-qualys-parsers-7). The list is Qualys's spellings mapped onto computing_core's
#: conventions; an ID computing_core does not list (``opensuse-tumbleweed``) is the distribution's own os-release ID.
_DISTROS = (
    (re.compile(r"\bdebian\b", re.I), "deb", "debian"),
    (re.compile(r"\bubuntu\b", re.I), "deb", "ubuntu"),
    (re.compile(r"\bamazon linux\b", re.I), "rpm", "amzn"),
    (re.compile(r"\b(red ?hat|rhel)\b", re.I), "rpm", "rhel"),
    (re.compile(r"\boracle linux\b", re.I), "rpm", "ol"),
    (re.compile(r"\bcentos\b", re.I), "rpm", "centos"),
    (re.compile(r"\bfedora\b", re.I), "rpm", "fedora"),
    (re.compile(r"\brocky\b", re.I), "rpm", "rocky"),
    (re.compile(r"\balma ?linux\b", re.I), "rpm", "almalinux"),
    (re.compile(r"\b(suse linux enterprise|sles)\b", re.I), "rpm", "sles"),
    (re.compile(r"\bopensuse leap\b", re.I), "rpm", "opensuse-leap"),
    (re.compile(r"\bopensuse tumbleweed\b", re.I), "rpm", "opensuse-tumbleweed"),
)
#: An RPM distribution named without saying which one: openSUSE with neither Leap nor Tumbleweed, or SUSE alone.
_RPM_UNSTATED = re.compile(r"\b(opensuse|suse)\b", re.I)
_EPOCH = re.compile(r"^\d+:")
#: One trailing architecture token with its dot. \Z, not $, which also matches just before a final newline.
_RPM_ARCH = re.compile(r"\.(x86_64|i[3-6]86|aarch64|arm64|ppc64le|s390x|noarch)\Z")


def _lines(results: str) -> list[str]:
    lines = results.replace("\r\n", "\n").split("\n")
    if lines and lines[0].lstrip().lower().startswith("#table"):
        lines = lines[1:]
    return lines


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.split("\t")]


def _is_header(line: str) -> bool:
    return tuple(cell.replace("_", " ").lower() for cell in _cells(line)) == _HEADER


def matches(results: str) -> bool:
    """True when the text begins with the package-table header, in any of its forms."""
    lines = _lines(results)
    return bool(lines) and _is_header(lines[0])


def platform_of(os_name: Any) -> tuple[str | None, str | None]:
    """The package type and the distribution an ``OS`` names, each None where it names none for sure.

    Two distributions named (``Red Hat ... CentOS``) name neither. A distribution that computing_core's rule
    refuses beside its type is never returned (``distro_problem``).
    """
    if not isinstance(os_name, str):
        return None, None
    named = {(ecosystem, distro) for pattern, ecosystem, distro in _DISTROS if pattern.search(os_name)}
    if len(named) == 1:
        ((ecosystem, distro),) = named
        return (ecosystem, distro) if distro_problem(ecosystem, distro) is None else (ecosystem, None)
    ecosystems = {ecosystem for ecosystem, _ in named}
    if not named and _RPM_UNSTATED.search(os_name):
        ecosystems = {"rpm"}
    return (ecosystems.pop() if len(ecosystems) == 1 else None), None


def without_arch(ecosystem: str | None, version: str) -> str:
    """The version with an RPM's trailing architecture token removed; any other version as given.

    Qualys writes every installed RPM as ``version-release.arch`` (``6.1.176-221.360.amzn2023.x86_64``) and the
    required version without the token. computing_core keeps architecture out of a package's identity (two
    architectures of one release are one node), so the token is spelling, not a second release.
    """
    return _RPM_ARCH.sub("", version) if ecosystem == "rpm" else version


def package_version(ecosystem: str | None, version: str | None) -> str | None:
    """The computing_core package version a reported version names, or None when it does not name one for sure.

    A dpkg epoch is left ambiguous: whether computing_core's version carries it is not settled here.
    """
    if ecosystem is None or not version:
        return None
    if ecosystem == "deb" and _EPOCH.match(version):
        return None
    return without_arch(ecosystem, version) or None


def _unambiguous(ecosystem: str | None, distro: str | None, name: str, version: str) -> bool:
    return bool(name) and distro is not None and package_version(ecosystem, version) is not None


def parse(detection: Mapping[str, Any]) -> list[PackageObservation]:
    results = detection.get("results")
    if not isinstance(results, str) or not matches(results):
        raise ParserFailed("the text does not begin with the package-table header")
    ecosystem, distro = platform_of(detection.get("os"))
    out: list[PackageObservation] = []
    for line in _lines(results)[1:]:
        cells = _cells(line)
        if len(cells) != 3 or not cells[0] or not cells[1]:
            break  # the table has ended; what follows is not package rows
        name, installed, required = cells
        out.append(PackageObservation(ecosystem, distro, name, installed, required or None, line, _unambiguous(ecosystem, distro, name, installed)))
    if not out:
        raise ParserFailed("a package-table header with no package row under it")
    return out
