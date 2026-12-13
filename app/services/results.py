"""Authorization and read projections for provisional run APIs."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from sqlalchemy.orm import Session, sessionmaker

from app.core_adapter.grainvision_results import sample_summary, sweep, validate_record
from app.domain.identity_contract import DevicePrincipal, Principal
from app.repositories.results import ResultsRepository, RunMetadata
from app.schemas.results import (
    EdgeRunResponse,
    EdgeRunResult,
    KernelsPage,
    RunCultivar,
    RunManifest,
    RunsPage,
    RunStatus,
    RunSummary,
    SampleSummaryResponse,
)

_STAFF = frozenset({"admin", "researcher"})
_FAILURE_CODES = frozenset(
    {
        "artifact_missing",
        "artifact_checksum_mismatch",
        "artifact_identity_mismatch",
        "artifact_unsupported",
        "artifact_retired",
        "runtime_config_unsupported",
        "runtime_config_hash_mismatch",
        "input_channel_mismatch",
        "registration_failed",
        "calibration_invalid",
        "calibration_reference_unavailable",
        "quantification_unsupported",
        "core_output_invalid",
        "invalid_result",
        "storage_unavailable",
        "input_asset_invalid",
        "lease_expired",
        "mask_too_large",
        "inference_failed",
    }
)
_SUMMARY = (
    "kernel_id",
    "kernel_index",
    "grain_class",
    "is_eligible_for_chalkiness",
    "measurement_validity",
    "invalid_reason",
    "grain_pixels",
    "chalky_pixels",
    "r_chalk",
    "is_chalky_at_050",
)


class ResultReadError(Exception):
    def __init__(self, code: str, status_code: int) -> None:
        self.code = code
        self.status_code = status_code


class ResultsService:
    def __init__(self, factory: sessionmaker[Session]) -> None:
        self.factory = factory

    @staticmethod
    def _authorize(repo: ResultsRepository, job, run, principal: Principal) -> None:
        if principal.role in _STAFF or (
            job is not None and job.requested_by_user_id == principal.user_id
        ):
            return
        pair_id = job.image_pair_id if job is not None else run.image_pair_id
        if principal.role == "operator" and repo.operator_pair_access(pair_id, principal.user_id):
            return
        else:
            raise ResultReadError("forbidden", 403)

    def _job(self, repo: ResultsRepository, run_id: UUID, principal: Principal):
        job = repo.job(run_id)
        run = repo.run(run_id)
        if job is None and run is None:
            raise ResultReadError("not_found", 404)
        self._authorize(repo, job, run, principal)
        return job, run

    @staticmethod
    def _status(job, run, meta: RunMetadata | None = None) -> RunStatus:
        cultivar = (
            RunCultivar(
                cultivar_id=meta.cultivar_id,
                nsic_code=meta.cultivar_nsic_code,
                common_name=meta.cultivar_common_name,
                grain_type=meta.cultivar_grain_type,
            )
            if meta is not None
            and meta.cultivar_id is not None
            and meta.cultivar_nsic_code is not None
            else None
        )
        extra = (
            {
                "sample_id": meta.sample_id,
                "session_id": meta.session_id,
                "cultivar": cultivar,
                "model_arm": meta.model_arm,
            }
            if meta is not None
            else {}
        )
        if job is None:
            return RunStatus(
                run_id=run.id,
                job_id=None,
                origin=run.origin,
                inference_location=run.inference_location,
                image_pair_id=run.image_pair_id,
                status="succeeded",
                created_at=run.created_at,
                finished_at=run.created_at,
                sealed=True,
                failure_code=None,
                **extra,
            )
        return RunStatus(
            run_id=job.run_id,
            job_id=job.id,
            origin=run.origin if run is not None else "server_worker",
            inference_location=job.inference_location,
            image_pair_id=job.image_pair_id,
            status=job.status,
            created_at=job.created_at,
            finished_at=job.finished_at,
            sealed=run is not None,
            failure_code=(
                job.last_error if job.last_error in _FAILURE_CODES else "inference_failed"
            )
            if job.status == "failed"
            else None,
            **extra,
        )

    def status(self, run_id: UUID, principal: Principal) -> RunStatus:
        with self.factory() as session:
            repo = ResultsRepository(session)
            job, run = self._job(repo, run_id, principal)
            pair_id = job.image_pair_id if job is not None else run.image_pair_id
            artifact_id = job.model_artifact_id if job is not None else run.model_artifact_id
            meta = repo.run_metadata(pair_id, artifact_id)
            return self._status(job, run, meta)

    def edge_run(
        self,
        run_id: UUID,
        principal: DevicePrincipal,
        *,
        after: int | None,
        limit: int,
        projection: str,
    ) -> EdgeRunResponse:
        with self.factory() as session:
            repo = ResultsRepository(session)
            job = repo.job(run_id)
            run = repo.run(run_id)
            if run is not None and run.origin == "edge_import":
                if repo.imported_device(run_id) != principal.device_id:
                    raise ResultReadError("not_found", 404)
                seal = repo.seal(run_id)
                if seal is None:
                    raise ResultReadError("not_found", 404)
                meta = repo.run_metadata(run.image_pair_id, run.model_artifact_id)
                return EdgeRunResponse(
                    **self._status(None, run, meta).model_dump(),
                    result=EdgeRunResult(
                        manifest=seal.manifest_json,
                        config_sha256=run.config_sha256,
                        artifact_sha256=run.artifact_sha256,
                        kernels=self._kernels_page(repo, run_id, after, limit, projection),
                    ),
                )
            if (
                job is None
                or job.requested_by_device_id != principal.device_id
                or job.inference_location != "hybrid_host_api"
            ):
                raise ResultReadError("not_found", 404)
            result = None
            if run is not None and (seal := repo.seal(run_id)) is not None:
                result = EdgeRunResult(
                    manifest=seal.manifest_json,
                    config_sha256=run.config_sha256,
                    artifact_sha256=run.artifact_sha256,
                    kernels=self._kernels_page(repo, run_id, after, limit, projection),
                )
            meta = repo.run_metadata(job.image_pair_id, job.model_artifact_id)
            return EdgeRunResponse(
                **self._status(job, run, meta).model_dump(),
                result=result,
            )

    def history(
        self,
        principal: Principal,
        *,
        image_pair_id: UUID | None,
        after: str | None,
        limit: int,
        sample_id: UUID | None = None,
        session_id: UUID | None = None,
        cultivar_id: UUID | None = None,
        device_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
        status: str | None = None,
    ) -> RunsPage:
        cursor = None
        if after:
            try:
                stamp, run = after.split("|", 1)
                cursor = (datetime.fromisoformat(stamp), UUID(run))
            except (ValueError, TypeError) as exc:
                raise ResultReadError("validation_error", 422) from exc
        from_utc = created_from.astimezone(UTC) if created_from is not None else None
        to_utc = created_to.astimezone(UTC) if created_to is not None else None
        if from_utc is not None and to_utc is not None and from_utc > to_utc:
            raise ResultReadError("validation_error", 422)
        with self.factory() as session:
            repo = ResultsRepository(session)
            rows = repo.history(
                after=cursor,
                limit=limit + 1,
                image_pair_id=image_pair_id,
                owner_id=None if principal.role in _STAFF else principal.user_id,
                operator_id=principal.user_id if principal.role == "operator" else None,
                sample_id=sample_id,
                session_id=session_id,
                cultivar_id=cultivar_id,
                device_id=device_id,
                created_from=from_utc,
                created_to=to_utc,
                status=status,
            )
            items = [self._status(job, run, meta) for job, run, meta in rows[:limit]]
            next_after = None
            if len(rows) > limit and items:
                last = items[-1]
                next_after = f"{last.created_at.isoformat()}|{last.run_id}"
            return RunsPage(items=items, next_after=next_after)

    def _sealed(self, repo: ResultsRepository, run_id: UUID, principal: Principal):
        self._job(repo, run_id, principal)
        seal = repo.seal(run_id)
        if seal is None:
            raise ResultReadError("not_found", 404)
        return seal

    def kernels(
        self,
        run_id: UUID,
        principal: Principal,
        *,
        after: int | None,
        limit: int,
        projection: str,
    ) -> KernelsPage:
        with self.factory() as session:
            repo = ResultsRepository(session)
            self._sealed(repo, run_id, principal)
            return self._kernels_page(repo, run_id, after, limit, projection)

    @staticmethod
    def _kernels_page(repo, run_id, after, limit, projection) -> KernelsPage:
        rows = repo.kernels(run_id, after=after, limit=limit + 1)
        page = rows[:limit]
        items = [row.record_json for row in page]
        if projection == "summary":
            items = [{key: item[key] for key in _SUMMARY} for item in items]
        return KernelsPage(
            items=items, next_after=page[-1].kernel_index if len(rows) > limit else None
        )

    def manifest(self, run_id: UUID, principal: Principal) -> RunManifest:
        with self.factory() as session:
            repo = ResultsRepository(session)
            seal = self._sealed(repo, run_id, principal)
            run = repo.run(run_id)
            pair = repo.pair(run.image_pair_id)
            assets = {"rgb": f"/v1/runs/{run_id}/assets/{pair.rgb_sha256}"}
            if pair.nir_sha256:
                assets["nir"] = f"/v1/runs/{run_id}/assets/{pair.nir_sha256}"
            if pair.source_manifest_sha256:
                assets["source_manifest"] = (
                    f"/v1/runs/{run_id}/assets/{pair.source_manifest_sha256}"
                )
            return RunManifest(
                run_id=run_id,
                manifest=seal.manifest_json,
                inference_location=run.inference_location,
                config_sha256=run.config_sha256,
                artifact_sha256=run.artifact_sha256,
                assets=assets,
            )

    def asset_allowed(
        self, run_id: UUID, sha256: str, principal: Principal
    ) -> Literal["image", "source_manifest"]:
        """Authorize a run asset and return which reader may serve it."""
        with self.factory() as session:
            repo = ResultsRepository(session)
            self._sealed(repo, run_id, principal)
            run = repo.run(run_id)
            pair = repo.pair(run.image_pair_id)
            if sha256 in {pair.rgb_sha256, pair.nir_sha256}:
                return "image"
            if pair.source_manifest_sha256 is not None and sha256 == pair.source_manifest_sha256:
                return "source_manifest"
            raise ResultReadError("not_found", 404)

    def export(self, run_id: UUID, principal: Principal, format: str) -> tuple[bytes, str]:
        with self.factory() as session:
            seal = self._sealed(ResultsRepository(session), run_id, principal)
            return (
                (seal.json_bytes, seal.json_sha256)
                if format == "json"
                else (seal.csv_bytes, seal.csv_sha256)
            )

    def sweep(self, run_id: UUID, principal: Principal) -> dict:
        with self.factory() as session:
            repo = ResultsRepository(session)
            self._sealed(repo, run_id, principal)
            records = [validate_record(row.record_json) for row in repo.all_kernels(run_id)]
            return sweep(str(run_id), records).model_dump(mode="json")

    @staticmethod
    def _parse_cursor(after: str | None) -> tuple[datetime, UUID] | None:
        if not after:
            return None
        try:
            stamp, run = after.split("|", 1)
            return (datetime.fromisoformat(stamp), UUID(run))
        except (ValueError, TypeError) as exc:
            raise ResultReadError("validation_error", 422) from exc

    @staticmethod
    def _build_run_summary(
        repo: ResultsRepository, run, sample_id: UUID, session_id: UUID, model_arm: str
    ) -> RunSummary:
        records = [validate_record(row.record_json) for row in repo.all_kernels(run.id)]
        computed = sample_summary(records)
        return RunSummary(
            run_id=run.id,
            sample_id=sample_id,
            session_id=session_id,
            image_pair_id=run.image_pair_id,
            model_arm=model_arm,
            quantification_paradigm=run.quantification_paradigm,
            created_at=run.created_at,
            **computed.model_dump(mode="python", exclude={"unmatched_kernel_count"}),
        )

    def run_summary(self, run_id: UUID, principal: Principal) -> RunSummary:
        with self.factory() as session:
            repo = ResultsRepository(session)
            self._sealed(repo, run_id, principal)
            context = repo.run_summary_context(run_id)
            if context is None:
                raise ResultReadError("not_found", 404)
            return self._build_run_summary(repo, *context)

    def sample_summary(
        self,
        sample_id: UUID,
        principal: Principal,
        *,
        model_arm: str | None = None,
        run_id: UUID | None = None,
        after: str | None = None,
        limit: int = 50,
    ) -> SampleSummaryResponse:
        cursor = self._parse_cursor(after)
        with self.factory() as session:
            repo = ResultsRepository(session)
            if not repo.sample_exists(sample_id):
                raise ResultReadError("not_found", 404)
            if run_id is not None:
                self._sealed(repo, run_id, principal)
                context = repo.run_summary_context(run_id)
                if context is None or context[1] != sample_id:
                    raise ResultReadError("not_found", 404)
            operator_id = principal.user_id if principal.role == "operator" else None
            rows = repo.sealed_sample_runs(
                sample_id,
                after=cursor,
                limit=limit + 1,
                operator_id=operator_id,
                model_arm=model_arm,
                run_id=run_id,
            )
            items = [self._build_run_summary(repo, *row) for row in rows[:limit]]
            if cursor is None:
                latest = items[0] if items else None
            else:
                latest_rows = repo.sealed_sample_runs(
                    sample_id,
                    after=None,
                    limit=1,
                    operator_id=operator_id,
                    model_arm=model_arm,
                    run_id=run_id,
                )
                latest = self._build_run_summary(repo, *latest_rows[0]) if latest_rows else None
            next_after = None
            if len(rows) > limit and items:
                last = items[-1]
                next_after = f"{last.created_at.isoformat()}|{last.run_id}"
            return SampleSummaryResponse(
                sample_id=sample_id,
                latest_run_summary=latest,
                items=items,
                next_after=next_after,
            )
