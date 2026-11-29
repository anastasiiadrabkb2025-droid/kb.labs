from __future__ import annotations

import json
from pathlib import Path

import pytest

from labs.lab05.analysis import analyze_records
from labs.lab05.main import main
from labs.lab05.parsing import HtmlStructureError, parse_page


def test_parse_page_ignores_outside_elements() -> None:
    html = """
    <html>
      <body>
        <article class="measurement" data-id="OUT-001">
          <time datetime="2026-10-19">2026-10-19</time>
          <span class="group">group-1</span>
          <span class="x">5</span>
          <span class="y">10</span>
        </article>
        <main id="measurements">
          <article class="measurement featured" data-id="V10-001">
            <h2>Observation <span>1</span></h2>
            <time datetime="2026-10-19">Date: 2026-10-19</time>
            <span class="group"> group-1 </span>
            <span class="x"> 4 </span>
            <span class="y"> 25,5 </span>
          </article>
        </main>
      </body>
    </html>
    """
    records = parse_page(html, "page_1.html")
    assert len(records) == 1
    assert records[0] == {
        "source_file": "page_1.html",
        "card_index": 1,
        "record_id": "V10-001",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": "4",
        "y": "25,5",
    }


def test_parse_page_missing_container_raises() -> None:
    with pytest.raises(HtmlStructureError):
        parse_page("<html><body><div>Empty</div></body></html>", "page_1.html")


def test_cleaning_comma_missing_y_and_invalid_text() -> None:
    records = [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "ID-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "3",
            "y": "19,5",
        },
        {
            "source_file": "page_1.html",
            "card_index": 2,
            "record_id": "ID-2",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "4",
            "y": "—",
        },
        {
            "source_file": "page_1.html",
            "card_index": 3,
            "record_id": "ID-3",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "5",
            "y": "abc",
        },
    ]
    clean_df, rejected_df, _, report = analyze_records(
        records, variant=10, threshold=20
    )
    quality = report["quality"]
    assert quality["raw_count"] == 3
    assert quality["clean_count"] == 2
    assert quality["rejected_count"] == 1
    assert quality["missing_y_count"] == 1
    assert clean_df.loc[0, "y"] == pytest.approx(19.5)
    assert rejected_df.loc[0, "record_id"] == "ID-3"


def test_duplicate_record_id_keeps_first_valid() -> None:
    records = [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "DUP-1",
            "observed_at": "2026-10-19",
            "group": "group-2",
            "x": "2",
            "y": "15",
        },
        {
            "source_file": "page_2.html",
            "card_index": 5,
            "record_id": "DUP-1",
            "observed_at": "2026-10-20",
            "group": "group-2",
            "x": "9",
            "y": "99",
        },
    ]
    clean_df, _, _, report = analyze_records(records, variant=10, threshold=20)
    quality = report["quality"]
    assert quality["duplicate_count"] == 1
    assert quality["clean_count"] == 1
    assert clean_df.loc[0, "source_file"] == "page_1.html"
    assert clean_df.loc[0, "y"] == pytest.approx(15.0)


def test_control_example_section_6_2() -> None:
    records = [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "C-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "1",
            "y": "10",
        },
        {
            "source_file": "page_1.html",
            "card_index": 2,
            "record_id": "C-2",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "2",
            "y": "",
        },
        {
            "source_file": "page_1.html",
            "card_index": 3,
            "record_id": "C-3",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "3",
            "y": "30",
        },
    ]
    _, _, group_df, report = analyze_records(records, variant=10, threshold=30)

    assert report["quality"] == {
        "raw_count": 3,
        "rejected_count": 0,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 1,
    }
    assert report["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert report["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert report["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }
    assert group_df.loc[0, "above_count"] == 1
    assert group_df.loc[0, "mean_y"] == pytest.approx(20.0)
    assert group_df.loc[0, "median_y"] == pytest.approx(20.0)


def test_negative_linear_correlation() -> None:
    records = [
        {
            "source_file": "page_1.html",
            "card_index": idx,
            "record_id": f"N-{idx}",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": str(x_val),
            "y": str(y_val),
        }
        for idx, (x_val, y_val) in enumerate([(1, 3), (2, 2), (3, 1)], start=1)
    ]
    _, _, _, report = analyze_records(records, variant=10, threshold=20)
    corr = report["correlation"]["overall"]
    assert corr["status"] == "ok"
    assert corr["pairs"] == 3
    assert corr["r"] == pytest.approx(-1.0)


def test_full_variant_10_dataset(tmp_path: Path) -> None:
    data_dir = Path("labs/lab05/data/variant_10")
    if not data_dir.is_dir():
        pytest.skip("Локальні файли variant_10 ще не розпаковано.")

    out_dir = tmp_path / "run_01"
    exit_code = main(["--input-dir", str(data_dir), "--output-dir", str(out_dir)])
    assert exit_code == 0

    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 10
    assert summary["threshold"] == 20
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"
