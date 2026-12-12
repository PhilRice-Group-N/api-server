"""Read frozen benchmark rows without aggregation."""

from sqlalchemy.orm import Session

from app.repositories.benchmarks import list_rows
from app.schemas.benchmarks import BenchmarkMetric, BenchmarkRecord, BenchmarksResponse, MetricIn


def list_benchmarks(session: Session, gate: str | None = None) -> BenchmarksResponse:
    items = []
    for report, dataset, metric in list_rows(session, gate):
        values = {name: getattr(metric, name) for name in MetricIn.model_fields}
        items.append(
            BenchmarkRecord(
                report_id=report.id,
                report_sha256=report.report_sha256,
                dataset_version_id=dataset.id,
                dataset_version_tag=dataset.version_tag,
                manifest_sha256=dataset.manifest_sha256,
                reference_snapshot_sha256=report.reference_snapshot_sha256,
                producer_git_sha=report.producer_git_sha,
                ai_core_version=report.ai_core_version,
                gate=report.gate,
                experiment_label=report.experiment_label,
                report_version=report.report_version,
                metric=BenchmarkMetric(**values),
            )
        )
    return BenchmarksResponse(items=items)
