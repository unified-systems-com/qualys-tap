"""The standard pages (`req-qualys-pages`): the bundle as written, then its Searches run on a loaded grid.

The first class reads the JSON only. The second imports the bundle through the real importer, loads an export
archive through ``manage.py qualys_load`` and executes every Search, so a query the grid refuses fails here and
not in a browser. How the pages look was checked in a browser against a dev stack, not here.
"""

import json
import re
import tomllib
from pathlib import Path

import pytest
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401 — trigger model registration
import tap_plugin.qualys.models  # noqa: F401 — trigger model registration
from tap_plugin.qualys.identity import subscription_key
from tap_plugin.qualys.tests.test_qualys_load import _load, make_archive

from tap_grid.grift.importer import grift_import
from tap_grid.gryphon.executor import execute_gryphon_raw

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "grift" / "pages.grift.json"
PAGES = {"/qualys", "/qualys/hosts", "/qualys/host", "/qualys/health"}
STANDARD = {"table_panel", "stat_card_panel", "text_panel", "html"}
# What a Search may name: this plugin's own types and computing_core's host and package.
VOCABULARY = ("qualys__", "computing_core__")


def bundle() -> dict:
    return json.loads(BUNDLE.read_text(encoding="utf-8"))


def of(kind: str) -> list[dict]:
    return [n for n in bundle()["batches"][0]["nodes"] if n["entity"]["entity_type"] == kind]


def edges(kind: str) -> list[dict]:
    return [e["edge"] for e in bundle()["batches"][0]["edges"] if e["edge"]["edge_type"] == kind]


def query(name: str) -> str:
    return next("\n".join(s["node"]["definition"]["query"]) for s in of("search") if s["node"]["name"] == f"qualys — {name}")


@pytest.mark.spec("req-qualys-pages-1", "req-qualys-pages-2", "req-qualys-pages-3")
class TestBundle:
    def test_the_bundle_is_registered(self):
        manifest = tomllib.loads((ROOT / "tap-plugin.toml").read_text(encoding="utf-8"))
        assert manifest["grift"]["pages"] == "grift/pages.grift.json"

    def test_the_four_pages_and_only_those(self):
        assert {p["node"]["slug"] for p in of("page")} == PAGES

    def test_the_page_that_needs_a_host_is_not_offered_without_one(self):
        hidden = {p["node"]["slug"] for p in of("page") if p["node"].get("discoverable") is False}
        assert hidden == {"/qualys/host"}

    def test_every_id_is_used_once(self):
        batch = bundle()["batches"][0]
        ids = [batch["batch_entity"]["entity_id"]] + [n["entity"]["entity_id"] for n in batch["nodes"]] + [e["entity"]["entity_id"] for e in batch["edges"]]
        assert len(ids) == len(set(ids))

    def test_every_panel_is_a_standard_type(self):
        """No custom panel type: the pages are data (`req-qualys-pages-2`)."""
        views = {p["node"]["view"] for p in of("panel")}
        assert {v.removeprefix("tap_web/panels/").removesuffix(".html") for v in views} <= STANDARD

    def test_every_slot_has_its_panel_and_every_panel_a_slot(self):
        panels = {p["entity"]["entity_id"]: p["node"]["slug"] for p in of("panel")}
        for page in of("page"):
            slots = {row["panel-id"] for column in page["node"]["layout"]["columns"].values() for row in column["rows"].values()}
            mounted = {e["properties"]["hotlink"]["value"]: panels[e["to_entity_id"]] for e in edges("USES_PANEL") if e["from_entity_id"] == page["entity"]["entity_id"]}
            assert set(mounted) == slots and all(slot == slug for slot, slug in mounted.items()), page["node"]["slug"]
        assert {e["to_entity_id"] for e in edges("USES_PANEL")} == set(panels)

    def test_every_table_and_card_reads_one_search_and_shows_only_what_it_returns(self):
        searches = {s["entity"]["entity_id"]: s["node"] for s in of("search")}
        used = set()
        for panel in of("panel"):
            links = [e["to_entity_id"] for e in edges("USES_SEARCH") if e["from_entity_id"] == panel["entity"]["entity_id"]]
            view = panel["node"]["view"]
            if "table_panel" not in view and "stat_card" not in view:
                assert links == []
                continue
            assert len(links) == 1, panel["node"]["slug"]
            used.add(links[0])
            returned = set(re.findall(r" AS ([a-z_]+)", " ".join(searches[links[0]]["definition"]["query"])))
            config = panel["node"]["config"]
            shown = {c["field"] for c in config["columns"]} if "columns" in config else {config["value_field"]}
            assert shown <= returned, (panel["node"]["slug"], shown - returned)
            for column in config.get("columns", []):
                template = (column.get("formatter_params") or {}).get("href_template", "")
                assert set(re.findall(r"\{([a-z_]+)\}", template)) <= returned, panel["node"]["slug"]
            for sort in config.get("initial_sort", []):
                assert sort["field"] in shown, panel["node"]["slug"]
        assert used == set(searches), "a Search no panel reads"

    def test_a_search_names_only_this_plugins_types_and_computing_cores(self):
        for search in of("search"):
            for label in re.findall(r"\(\w+:([a-z0-9_]+)\)", " ".join(search["node"]["definition"]["query"])):
                assert label.startswith(VOCABULARY), (search["node"]["name"], label)

    def test_no_search_orders_a_traversal(self):
        """Gryphon refuses ORDER BY on a traversal pattern; the table sorts instead."""
        for search in of("search"):
            text = " ".join(search["node"]["definition"]["query"])
            assert not ("ORDER BY" in text and "]->" in text), search["node"]["name"]

    def test_links_between_pages_point_at_pages_of_the_bundle(self):
        text = BUNDLE.read_text(encoding="utf-8")
        targets = set(re.findall(r'"(/qualys[a-z/]*)\?', text)) | set(re.findall(r'href=\\"(/qualys[a-z/]*)\\"', text))
        assert targets and targets <= PAGES

    def test_no_known_exploited_count(self):
        """Qualys's detection data carries no KEV flag, so no tile claims a count of it (atc2, 2026-12-13)."""
        assert not any("kev" in json.dumps(s["node"]["definition"]).lower() for s in of("search"))


@pytest.mark.django_db
@pytest.mark.spec("req-qualys-pages-4")
class TestSearchesOnALoadedGrid:
    @pytest.fixture
    def rows(self, tmp_path):
        result = grift_import(bundle())
        assert result.success, result.errors
        _load(make_archive(tmp_path))

        def run(name: str, **inputs) -> list[dict]:
            # The default connection, not the read-only role: a test's rows are in its own open transaction.
            return execute_gryphon_raw(query(name), inputs, db_alias="default").get("rows", [])

        return run

    def test_every_search_runs(self, rows):
        for search in of("search"):
            needs = (search["node"].get("input_schema") or {}).get("required", [])
            rows(search["node"]["name"].removeprefix("qualys — "), **dict.fromkeys(needs, "x"))

    def test_the_cards_count_open_and_resolved_apart(self, rows):
        # hld-ec2-assembled: four detections, one of them Fixed.
        assert rows("card-open") == [{"n": 3}] and rows("card-resolved") == [{"n": 1}]

    def test_the_severity_card_counts_only_four_and_five(self, rows):
        open_severities = [r["severity"] for r in rows("open-detections")]
        assert rows("card-severe") == [{"n": sum(1 for s in open_severities if s in ("4", "5"))}]

    def test_an_open_detection_names_its_host_for_the_link(self, rows):
        found = rows("open-detections")
        hosts = {(r["subscription"], r["host_id"]) for r in rows("hosts")}
        assert found and all((r["subscription"], r["host_id"]) in hosts for r in found)

    def test_the_fix_version_reaches_the_table_as_a_list(self, rows):
        observed = [o for r in rows("open-detections") for o in (r["packages"] or [])]
        assert observed and all("required_version" in o and "name" in o for o in observed)

    def test_the_host_page_shows_every_state_of_a_hosts_detections(self, rows):
        hosts = {(r["subscription"], r["host_id"]) for r in rows("hosts")}
        states = {r["state"] for subscription, host_id in hosts for r in rows("host-detections", subscription=subscription, host_id=host_id)}
        assert states == {"open", "resolved"}

    def test_an_unknown_host_is_no_rows_and_not_an_error(self, rows):
        for name in ("host-identity", "host-detections", "host-packages"):
            assert rows(name, subscription=subscription_key("acme"), host_id="0") == []

    def test_health_lists_the_run_with_its_record_id(self, rows):
        (run,) = rows("runs")
        assert run["id"] and run["source"] == "file"
        assert [s["instance_name"] for s in rows("subscriptions")] == ["acme"]
