"""Indicator exports preserve classification and provenance; related values remain unknown."""
import csv
import io
import json

from meli_cti.reporting import ThreatIntelligenceReport


def export_indicators(report: ThreatIntelligenceReport, format: str) -> str:
    records = [item.model_dump(mode="json") for item in report.indicators]
    if format == "json":
        return json.dumps({"sample_sha256": report.sample_sha256, "indicators": records}, ensure_ascii=False, indent=2)
    if format != "csv":
        raise ValueError("unsupported export format")
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["type", "value", "classification", "confidence", "observations_json"])
    for item in records:
        writer.writerow([_cell(item["type"]), _cell(item["value"]), item["classification"], item["relationship_confidence"], _cell(json.dumps(item["observations"], ensure_ascii=False))])
    return output.getvalue()


def _cell(value: str) -> str:
    # Prevent spreadsheet applications from interpreting source data as formulas.
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")) else value
