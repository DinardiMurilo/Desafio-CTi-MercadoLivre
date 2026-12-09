import csv
import io
import json

from meli_cti.database import Database
from meli_cti.exports import export_indicators
from test_phase4 import _report


def test_exports_preserve_provenance_and_escape_formulas():
    report = _report()
    report.indicators[0].value = '=HYPERLINK("https://example.test")'
    exported = json.loads(export_indicators(report, "json"))
    assert exported["indicators"][0]["observations"]
    rows = list(csv.reader(io.StringIO(export_indicators(report, "csv"))))
    assert rows[1][1].startswith("'=")
    assert rows[1][2] == report.indicators[0].classification


def test_duplicates_count_distinct_scans(tmp_path):
    database = Database(tmp_path / "cti.db")
    database.initialize()
    report = _report()
    database.save_report(report, "complete")
    assert database.duplicate_indicators() == []
    database.save_report(report, "complete")
    duplicates = database.duplicate_indicators()
    assert duplicates
    assert all(item["scan_count"] == 2 for item in duplicates)
