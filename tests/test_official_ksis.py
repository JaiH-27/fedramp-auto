"""FedRAMP's published KSIs, and the evidence a scan can offer for them"""

import importlib.util
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from fedramp_auto.gaps.official import assess_evidence, load_catalogue

SCRIPT = Path(__file__).parent.parent / "scripts" / "update_official_ksis.py"
_spec = importlib.util.spec_from_file_location("update_official_ksis", SCRIPT)
updater = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(updater)


def _rules() -> dict:
    return {
        "info": {"title": "Rules", "version": "2026.01.01.01"},
        "KSI": {
            "ABC": {
                "id": "KSI-ABC",
                "name": "Example",
                "indicators": {
                    "KSI-ABC-ONE": {
                        "name": "Plain",
                        "statement": "Always applies.",
                        "controls": ["ac-2", "ac-2.1"],
                    },
                    "KSI-ABC-TWO": {
                        "name": "Varies",
                        "varies_by_class": {
                            "b": {"statement": "**Optional:** Do the thing."},
                            "c": {"statement": "Do the thing."},
                        },
                        "controls": [],
                    },
                },
            }
        },
    }


def test_controls_are_converted_to_this_projects_format():
    assert updater.normalise_control("ac-2") == "AC-2"
    assert updater.normalise_control("ac-2.1") == "AC-2(1)"


def test_builder_keeps_the_source_version():
    assert updater.build_catalogue(_rules())["version"] == "2026.01.01.01"


def test_class_variants_use_the_mandatory_wording():
    plain, varies = updater.build_catalogue(_rules())["themes"][0]["indicators"]
    assert plain["controls"] == ["AC-2", "AC-2(1)"]
    assert plain["optional_for_classes"] == []
    assert varies["statement"] == "Do the thing."
    assert varies["optional_for_classes"] == ["b"]


def test_catalogue_matches_the_published_release():
    catalogue = load_catalogue()
    assert catalogue["version"] == "2026.11.02.01"
    assert len(catalogue["themes"]) == 10
    assert sum(len(t["indicators"]) for t in catalogue["themes"]) == 46


def test_every_official_id_follows_the_published_scheme():
    for theme in load_catalogue()["themes"]:
        for indicator in theme["indicators"]:
            assert indicator["ksi_id"].startswith(theme["id"] + "-")


def test_no_controls_found_means_no_evidence():
    result = assess_evidence([])
    assert result["with_evidence"] == 0
    assert result["total"] == 46


def test_evidence_lists_only_the_controls_that_were_found():
    result = assess_evidence(["ac-2", "NOT-A-CONTROL"])
    indicators = [i for t in result["themes"] for i in t["indicators"]]
    assert result["with_evidence"] == sum(1 for i in indicators if "AC-2" in i["controls"])
    assert all(i["controls_found"] in ([], ["AC-2"]) for i in indicators)


def test_results_never_claim_a_ksi_is_met():
    # Evidence is all this tool can offer for an official KSI, even with every control found
    every_control = {c for t in load_catalogue()["themes"] for i in t["indicators"]
                     for c in i["controls"]}
    indicator = assess_evidence(every_control)["themes"][0]["indicators"][0]
    assert not {"satisfied", "met", "passed"} & set(indicator)
