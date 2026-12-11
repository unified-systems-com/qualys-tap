"""A QID the knowledge base returns with no CVE_LIST names no CVE (unified-systems-com/qualys-tap#145).

Qualys's DTD makes ``CVE_LIST`` one or more ``CVE`` elements, so a QID that names none leaves it out. Read as
unknown, that QID made its host "unsure": its findings never resolved and its claims stayed partial, so a re-run
could not converge. A QID the knowledge base did not return stays unknown.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration

from tap_grid.grift.importer import grift_import
from tap_grid.registry import get_model_class
from tap_plugin.qualys import neutral
from tap_plugin.qualys.decompose import COMPLETE, Result, Run, decompose, document
from tap_plugin.qualys.identity import subscription_key
from tap_plugin.qualys.parse import parse_detection_page, parse_knowledgebase_page
from tap_plugin.qualys.store import GridStore
from tap_plugin.qualys.tests.test_qualys_decompose import FakeGrid

FIXTURES = Path(__file__).resolve().parent / "fixtures"
HOST = "https://qualysapi.qg2.apps.qualys.com"
KEY = subscription_key("acme")
CVE = "CVE-2024-40780"
# The assembled page's host 1001 carries four QIDs; only 6666666 names a CVE in the knowledge base built here.
NO_CVE_QIDS = ("38170", "11827", "45038")


def _vuln_block(body: bytes) -> bytes:
    return body[body.index(b"<VULN>"): body.index(b"</VULN>") + len(b"</VULN>")]


def _without_cve_list(vuln: bytes, qid: str) -> bytes:
    start, end = vuln.index(b"<CVE_LIST>"), vuln.index(b"</CVE_LIST>") + len(b"</CVE_LIST>")
    return (vuln[:start] + vuln[end:]).replace(b"<QID>6666666</QID>", f"<QID>{qid}</QID>".encode())


def _kb_body(*no_cve_qids: str) -> bytes:
    """Qualys's documented sample, plus a copy of its VULN with CVE_LIST left out for each QID given."""
    body = (FIXTURES / "kb-documented.xml").read_bytes()
    vuln = _vuln_block(body)
    extra = b"".join(_without_cve_list(vuln, qid) for qid in no_cve_qids)
    return body.replace(b"</VULN_LIST>", extra + b"</VULN_LIST>")


def _detections(status: str) -> bytes:
    body = (FIXTURES / "hld-ec2-assembled.xml").read_bytes()
    start, end = body.index(b"<WARNING>"), body.index(b"</WARNING>") + len(b"</WARNING>")
    body = body[:start] + body[end:]
    # 6666666 is the first detection on the page, so its STATUS is the first one.
    return body.replace(b"<STATUS>Active</STATUS>", f"<STATUS>{status}</STATUS>".encode(), 1)


def _run(at: datetime) -> Run:
    return Run(api_host=HOST, instance_name="acme", source="file", read_kind=COMPLETE, started_at=at, read_at=at, applied_filter={},
               knowledgebase_asked={"6666666", *NO_CVE_QIDS})


def _load(status: str, at: datetime) -> Result:
    run = _run(at)
    result = decompose(run, [parse_detection_page(_detections(status))], [parse_knowledgebase_page(_kb_body(*NO_CVE_QIDS))], GridStore())
    imported = grift_import(document(result, run))
    assert not imported.errors, imported.errors
    return result


class TestParse:
    def test_a_returned_qid_with_no_cve_list_names_none(self) -> None:
        page = parse_knowledgebase_page(_kb_body("11827"))
        lists = {v["qid"]: v["cve_list"] for v in page.vulns}
        assert lists == {"6666666": [{"id": CVE, "url": f"http://cve.mitre.org/cgi-bin/cvename.cgi?name={CVE}"}], "11827": []}


class TestHeldRows:
    def _grid(self, kb_returned: bool | None) -> FakeGrid:
        grid = FakeGrid()
        grid.qid_rows = {q: {"qid": q, "cve_list": None, "cvss_v2": None, "cvss_v3": None, "kb_returned": kb_returned} for q in NO_CVE_QIDS}
        return grid

    def _decompose(self, grid: FakeGrid) -> Result:
        # The knowledge base returns only 6666666 this run; the other three QIDs come from the grid.
        kb = [parse_knowledgebase_page((FIXTURES / "kb-documented.xml").read_bytes())]
        return decompose(_run(datetime(2026, 11, 20, 18, tzinfo=UTC)), [parse_detection_page(_detections("Active"))], kb, grid)

    def test_a_held_row_the_knowledge_base_returned_names_none(self) -> None:
        # Stored before the parse read an absent CVE_LIST as []: null beside kb_returned true heals without a rewrite.
        result = self._decompose(self._grid(True))
        assert "hosts_with_unknown_qids" not in result.counters
        assert result.authority and {c["read"] for c in result.authority} == {"complete"}

    @pytest.mark.parametrize("kb_returned", [False, None])
    def test_a_held_row_the_knowledge_base_did_not_return_stays_unknown(self, kb_returned: bool | None) -> None:
        result = self._decompose(self._grid(kb_returned))
        assert result.counters["hosts_with_unknown_qids"] == 1
        assert {c["read"] for c in result.authority if c["anchor"]["entity_type"] == neutral.FINDING_TYPE} == {"partial"}


@pytest.mark.django_db
class TestTwoRuns:
    def test_a_fixed_detection_resolves_its_finding_beside_no_cve_qids(self) -> None:
        """Run 1 opens the finding; run 2 reports its detection Fixed and the finding resolves, claims complete."""
        first = _load("Active", datetime(2026, 11, 20, 18, tzinfo=UTC))
        finding = get_model_class(neutral.FINDING_TYPE).objects.get(**neutral.finding_key(KEY, "1001", CVE))
        assert finding.status == "open"
        assert "hosts_with_unknown_qids" not in first.counters

        second = _load("Fixed", datetime(2026, 11, 21, 18, tzinfo=UTC))
        finding.refresh_from_db()
        assert finding.status == "resolved"
        assert "findings_not_resolved_unknown_qids" not in second.counters
        claims: dict[str, Any] = {c["edge_type"]: c["read"] for c in second.authority if c["anchor"]["entity_type"] == neutral.FINDING_TYPE}
        assert claims == {neutral.CARRIES: "complete", neutral.FOUND_ON: "complete", neutral.DETAILS: "complete"}
