"""Analytics summary service backed by core-computed per-run summaries and sealed kernels."""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import UUID

from sqlalchemy.orm import Session, sessionmaker

from app.core_adapter.grainvision_results import sample_summary, validate_record
from app.domain.identity_contract import Principal
from app.repositories.analytics import AnalyticsRepository, SealedRunAnalyticsRow
from app.schemas.analytics import (
    AnalyticsBucketItem,
    AnalyticsGroupItem,
    AnalyticsSummaryResponse,
    RChalkHistogramBin,
    TimeBucket,
)

_BIN_COUNT = 20
_BIN_WIDTH = Decimal("0.05")
# Runs whose kernels are loaded together; bounds memory independent of population size.
_RUN_BATCH = 25


class AnalyticsError(Exception):
    def __init__(self, code: str, status_code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.message = message


def _bucket_start(value: datetime, bucket: TimeBucket) -> datetime:
    utc = value.astimezone(UTC)
    if bucket == "hour":
        return utc.replace(minute=0, second=0, microsecond=0)
    if bucket == "day":
        return utc.replace(hour=0, minute=0, second=0, microsecond=0)
    if bucket == "week":
        monday = utc - timedelta(days=utc.weekday())
        return monday.replace(hour=0, minute=0, second=0, microsecond=0)
    return utc.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def _encode_series_cursor(key: tuple[str, str, str, str]) -> str:
    raw = json.dumps(list(key), separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_series_cursor(token: str) -> tuple[str, str, str, str]:
    try:
        padded = token + "=" * (-len(token) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(decoded, list) or len(decoded) != 4:
            raise ValueError("invalid cursor shape")
        if not all(isinstance(part, str) for part in decoded):
            raise ValueError("invalid cursor types")
        # Verify the timestamp portion parses cleanly.
        datetime.fromisoformat(decoded[0])
        return (decoded[0], decoded[1], decoded[2], decoded[3])
    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error) as exc:
        raise AnalyticsError("validation_error", 422, "Invalid pagination cursor.") from exc


@dataclass
class _Accumulator:
    run_count: int = 0
    detected_count: int = 0
    eligible_valid_kernel_count: int = 0
    excluded_kernel_count: int = 0
    invalid_kernel_count: int = 0
    chalky_kernel_count: int = 0
    single_run_summary: object | None = None
    # Running sum of valid r_chalk values (Neumaier compensation, matching CPython 3.12 sum())
    # and their count, so no per-kernel array is retained.
    r_sum: float = 0.0
    r_comp: float = 0.0
    r_count: int = 0

    def _add_ratio(self, value: float) -> None:
        total = self.r_sum + value
        if abs(self.r_sum) >= abs(value):
            self.r_comp += (self.r_sum - total) + value
        else:
            self.r_comp += (value - total) + self.r_sum
        self.r_sum = total
        self.r_count += 1

    def add(self, run_summary_obj, valid_r_chalks: list[float]) -> None:
        self.run_count += 1
        self.detected_count += run_summary_obj.detected_count
        self.eligible_valid_kernel_count += run_summary_obj.eligible_valid_kernel_count
        self.excluded_kernel_count += run_summary_obj.excluded_kernel_count
        self.invalid_kernel_count += run_summary_obj.invalid_kernel_count
        if run_summary_obj.chalky_kernel_count is not None:
            self.chalky_kernel_count += run_summary_obj.chalky_kernel_count
        for value in valid_r_chalks:
            self._add_ratio(value)
        self.single_run_summary = run_summary_obj if self.run_count == 1 else None

    def metrics(self) -> dict[str, object]:
        # Single-run groups pass through grainvision_core's SampleSummary verbatim.
        if self.single_run_summary is not None:
            s = self.single_run_summary
            return {
                "run_count": 1,
                "detected_count": s.detected_count,
                "eligible_valid_kernel_count": s.eligible_valid_kernel_count,
                "excluded_kernel_count": s.excluded_kernel_count,
                "invalid_kernel_count": s.invalid_kernel_count,
                "chalky_kernel_count": s.chalky_kernel_count,
                "count_chalky_pct": s.count_chalky_pct,
                "mean_r_chalk": s.mean_r_chalk,
            }
        if self.eligible_valid_kernel_count == 0:
            return {
                "run_count": self.run_count,
                "detected_count": self.detected_count,
                "eligible_valid_kernel_count": 0,
                "excluded_kernel_count": self.excluded_kernel_count,
                "invalid_kernel_count": self.invalid_kernel_count,
                "chalky_kernel_count": None,
                "count_chalky_pct": None,
                "mean_r_chalk": None,
            }
        count_pct = round(100.0 * self.chalky_kernel_count / self.eligible_valid_kernel_count, 4)
        mean_r = round((self.r_sum + self.r_comp) / self.r_count, 6) if self.r_count else None
        return {
            "run_count": self.run_count,
            "detected_count": self.detected_count,
            "eligible_valid_kernel_count": self.eligible_valid_kernel_count,
            "excluded_kernel_count": self.excluded_kernel_count,
            "invalid_kernel_count": self.invalid_kernel_count,
            "chalky_kernel_count": self.chalky_kernel_count,
            "count_chalky_pct": count_pct,
            "mean_r_chalk": mean_r,
        }


def _bin_index(raw: float) -> int:
    dec = Decimal(str(raw))
    if dec < 0:
        return 0
    return min(int(dec / _BIN_WIDTH), _BIN_COUNT - 1)


def _histogram(counts: list[int]) -> list[RChalkHistogramBin]:
    return [
        RChalkHistogramBin(
            bin_start=round(i * 0.05, 2),
            bin_end=round((i + 1) * 0.05, 2),
            count=counts[i],
        )
        for i in range(_BIN_COUNT)
    ]


def _batches(rows: list[SealedRunAnalyticsRow]) -> Iterator[list[SealedRunAnalyticsRow]]:
    for start in range(0, len(rows), _RUN_BATCH):
        yield rows[start : start + _RUN_BATCH]


class AnalyticsService:
    def __init__(self, factory: sessionmaker[Session]) -> None:
        self.factory = factory

    def summary(
        self,
        principal: Principal,
        *,
        bucket: TimeBucket = "day",
        created_from: datetime | None = None,
        created_to: datetime | None = None,
        cultivar_id: UUID | None = None,
        device_id: UUID | None = None,
        model_arm: str | None = None,
        sample_id: UUID | None = None,
        after: str | None = None,
        limit: int = 100,
    ) -> AnalyticsSummaryResponse:
        from_utc = created_from.astimezone(UTC) if created_from is not None else None
        to_utc = created_to.astimezone(UTC) if created_to is not None else None
        if from_utc is not None and to_utc is not None and from_utc > to_utc:
            raise AnalyticsError("validation_error", 422, "Request validation failed.")
        after_key = _decode_series_cursor(after) if after is not None else None
        operator_id = principal.user_id if principal.role == "operator" else None

        with self.factory() as session:
            repo = AnalyticsRepository(session)
            runs = repo.sealed_runs(
                operator_id=operator_id,
                created_from=from_utc,
                created_to=to_utc,
                cultivar_id=cultivar_id,
                device_id=device_id,
                model_arm=model_arm,
                sample_id=sample_id,
            )

            overall = _Accumulator()
            histogram_counts = [0] * _BIN_COUNT
            bucket_groups: dict[
                tuple[str, str, str, str],
                tuple[datetime, SealedRunAnalyticsRow, _Accumulator],
            ] = {}
            cultivar_groups: dict[str | None, tuple[str | None, _Accumulator]] = {}
            device_groups: dict[str | None, tuple[str | None, _Accumulator]] = {}
            arm_groups: dict[str, _Accumulator] = {}

            for batch in _batches(runs):
                kernels_map = repo.kernels_by_run([row.run_id for row in batch])
                for row in batch:
                    records = [validate_record(rec) for rec in kernels_map.get(row.run_id, ())]
                    computed = sample_summary(records)
                    valid_r = [
                        r.r_chalk
                        for r in records
                        if r.measurement_validity == "valid" and r.r_chalk is not None
                    ]
                    overall.add(computed, valid_r)
                    for value in valid_r:
                        histogram_counts[_bin_index(value)] += 1

                    b_start = _bucket_start(row.created_at, bucket)
                    b_key = (
                        b_start.isoformat(),
                        str(row.cultivar_id) if row.cultivar_id is not None else "",
                        str(row.device_id) if row.device_id is not None else "",
                        row.model_arm,
                    )
                    if b_key not in bucket_groups:
                        bucket_groups[b_key] = (b_start, row, _Accumulator())
                    bucket_groups[b_key][2].add(computed, valid_r)

                    c_key = str(row.cultivar_id) if row.cultivar_id is not None else None
                    c_label = row.cultivar_nsic_code
                    if c_key not in cultivar_groups:
                        cultivar_groups[c_key] = (c_label, _Accumulator())
                    cultivar_groups[c_key][1].add(computed, valid_r)

                    d_key = str(row.device_id) if row.device_id is not None else None
                    d_label = row.device_display_name
                    if d_key not in device_groups:
                        device_groups[d_key] = (d_label, _Accumulator())
                    device_groups[d_key][1].add(computed, valid_r)

                    if row.model_arm not in arm_groups:
                        arm_groups[row.model_arm] = _Accumulator()
                    arm_groups[row.model_arm].add(computed, valid_r)

        ordered_keys = sorted(bucket_groups.keys())
        if after_key is not None:
            ordered_keys = [k for k in ordered_keys if k > after_key]
        page_keys = ordered_keys[:limit]
        next_after = (
            _encode_series_cursor(page_keys[-1])
            if len(ordered_keys) > limit and page_keys
            else None
        )

        series = [
            AnalyticsBucketItem(
                bucket_start=bucket_groups[k][0],
                cultivar_id=bucket_groups[k][1].cultivar_id,
                cultivar_nsic_code=bucket_groups[k][1].cultivar_nsic_code,
                cultivar_common_name=bucket_groups[k][1].cultivar_common_name,
                device_id=bucket_groups[k][1].device_id,
                device_display_name=bucket_groups[k][1].device_display_name,
                model_arm=bucket_groups[k][1].model_arm,
                **bucket_groups[k][2].metrics(),
            )
            for k in page_keys
        ]
        by_cultivar = [
            AnalyticsGroupItem(
                group_key=key,
                group_label=cultivar_groups[key][0],
                **cultivar_groups[key][1].metrics(),
            )
            for key in sorted(cultivar_groups.keys(), key=lambda x: (x is None, x or ""))
        ]
        by_device = [
            AnalyticsGroupItem(
                group_key=key,
                group_label=device_groups[key][0],
                **device_groups[key][1].metrics(),
            )
            for key in sorted(device_groups.keys(), key=lambda x: (x is None, x or ""))
        ]
        by_model_arm = [
            AnalyticsGroupItem(
                group_key=arm,
                group_label=arm,
                **arm_groups[arm].metrics(),
            )
            for arm in sorted(arm_groups.keys())
        ]

        return AnalyticsSummaryResponse(
            bucket=bucket,
            date_from=from_utc,
            date_to=to_utc,
            series=series,
            next_after=next_after,
            by_cultivar=by_cultivar,
            by_device=by_device,
            by_model_arm=by_model_arm,
            r_chalk_histogram=_histogram(histogram_counts),
            **overall.metrics(),
        )
