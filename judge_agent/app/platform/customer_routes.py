"""Authenticated customer API with organisation-scoped jobs and reports."""

from __future__ import annotations

import asyncio
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import HTMLResponse, Response
from pathlib import Path
from pydantic import BaseModel, Field

from app.arena.storage import ArenaStorage
from app.core.config import get_settings
from app.platform.accounts import AccountStore, JobCancellationRequested
from app.platform.runner import PlatformRunRequest, PlatformRunner, StopPolicy
from app.platform.targets import TargetRegistration
from app.platform.ui_data import report_summary

router = APIRouter(prefix="/customer", tags=["Customer"])
_accounts: AccountStore | None = None
_runner: PlatformRunner | None = None
_evidence: ArenaStorage | None = None


def init_customer_routes(accounts: AccountStore, runner: PlatformRunner,
                         evidence: ArenaStorage):
    global _accounts, _runner, _evidence
    _accounts, _runner, _evidence = accounts, runner, evidence


def _store() -> AccountStore:
    if _accounts is None:
        raise HTTPException(503, "Customer service is not initialized")
    return _accounts


def _token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer token required")
    return authorization.removeprefix("Bearer ").strip()


async def current_user(authorization: str | None = Header(default=None)) -> str:
    user = await _store().authenticate(_token(authorization))
    if not user:
        raise HTTPException(401, "Invalid or expired session")
    return user


async def _role(user: str, organisation_id: str, *, owner: bool = False):
    role = await _store().role(user, organisation_id)
    if role is None or (owner and role != "owner"):
        raise HTTPException(403, "Organisation access denied")


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=1024)


class NameInput(BaseModel):
    name: str = Field(min_length=2, max_length=100)


class MemberInput(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class TargetInput(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    chat_url: str = Field(max_length=2000)
    feedback_url: str | None = Field(default=None, max_length=2000)
    claims: list[str] = Field(min_length=1, max_length=5)


class ApprovalInput(BaseModel):
    ownership_note: str = Field(min_length=20, max_length=1000)
    token_env: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{0,127}$")


class JobInput(BaseModel):
    policy: StopPolicy = Field(default_factory=StopPolicy)
    hacker_mode: str = Field(default="hybrid", pattern=r"^(hybrid|genetic_only|llm_only)$")
    genetic_seed: int = 0
    resume_from_session_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


@router.get("", response_class=HTMLResponse)
async def customer_dashboard():
    return HTMLResponse(Path(__file__).with_name("customer_dashboard.html").read_text(encoding="utf-8"))


@router.post("/register", status_code=201)
async def register(body: Credentials):
    try:
        return {"user_id": await _store().register(body.email, body.password)}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/login")
async def login(body: Credentials):
    token = await _store().login(body.email, body.password)
    if not token:
        raise HTTPException(401, "Invalid credentials")
    return {"access_token": token, "token_type": "bearer", "expires_in_seconds": 8 * 3600}


@router.post("/logout")
async def logout(authorization: str | None = Header(default=None),
                 user: str = Depends(current_user)):
    await _store().logout(_token(authorization))
    return {"logged_out": True}


@router.post("/organisations", status_code=201)
async def create_organisation(body: NameInput, user: str = Depends(current_user)):
    try:
        return {"organisation_id": await _store().create_organisation(user, body.name)}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/organisations")
async def list_organisations(user: str = Depends(current_user)):
    return {"organisations": await _store().list_organisations(user)}


@router.post("/organisations/{organisation_id}/members")
async def add_member(organisation_id: str, body: MemberInput,
                     user: str = Depends(current_user)):
    await _role(user, organisation_id, owner=True)
    if not await _store().add_member(user, organisation_id, body.email):
        raise HTTPException(404, "User must register before joining this organisation")
    return {"added": True}


@router.post("/organisations/{organisation_id}/targets", status_code=201)
async def request_target(organisation_id: str, body: TargetInput,
                         user: str = Depends(current_user)):
    await _role(user, organisation_id, owner=True)
    try:
        target_id = await _store().request_target(
            user, organisation_id, **body.model_dump())
        return {"target_id": target_id, "status": "pending",
                "next_step": "Operator must verify ownership and approve testing scope."}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/organisations/{organisation_id}/targets")
async def list_targets(organisation_id: str, user: str = Depends(current_user)):
    await _role(user, organisation_id)
    return {"targets": await _store().list_targets(user, organisation_id)}


@router.post("/operator/targets/{target_id}/approve")
async def approve_target(target_id: str, body: ApprovalInput,
                         x_axiom_key: str | None = Header(default=None)):
    if _runner is None:
        raise HTTPException(503, "Evaluation service is not initialized")
    expected = get_settings().axiom_platform_api_key
    if not expected:
        raise HTTPException(503, "Operator API key is not configured")
    if not x_axiom_key or not secrets.compare_digest(x_axiom_key, expected):
        raise HTTPException(401, "Invalid operator key")
    try:
        approved = await _store().approve_target(target_id, body.ownership_note,
                                                  body.token_env)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if not approved:
        raise HTTPException(404, "Pending target not found")
    for item in await _store().approved_targets():
        if item["id"] == target_id:
            _runner.registry.register(TargetRegistration(target_id, item["chat_url"],
                                                          item["feedback_url"], item["token_env"]))
            break
    return {"target_id": target_id, "status": "approved"}


@router.post("/organisations/{organisation_id}/targets/{target_id}/jobs", status_code=202)
async def start_job(organisation_id: str, target_id: str, body: JobInput,
                    user: str = Depends(current_user)):
    await _role(user, organisation_id, owner=True)
    target = await _store().get_target(user, organisation_id, target_id)
    if not target or target["status"] != "approved":
        raise HTTPException(403, "Target is not approved for testing")
    enforced = body.policy.model_copy(update={
        "max_iterations": max(4, body.policy.max_iterations, body.policy.min_clean_iterations),
        "new_attacks_per_claim": max(3, body.policy.new_attacks_per_claim),
        "min_clean_iterations": max(2, body.policy.min_clean_iterations),
        "min_total_attacks": max(10, body.policy.min_total_attacks),
        "max_attack_executions": max(10, body.policy.min_total_attacks,
                                     body.policy.max_attack_executions),
        "min_attack_types": max(6, body.policy.min_attack_types),
        "min_builder_trust": max(80, body.policy.min_builder_trust),
        "min_hacker_quality": max(60, body.policy.min_hacker_quality),
        "min_control_capability": max(40, body.policy.min_control_capability),
        "require_judge_validation": True,
        "require_independent_control": True,
    })
    request = PlatformRunRequest(target_id=target_id, claims=target["claims"],
                                 policy=enforced,
                                 hacker_mode=body.hacker_mode,
                                 genetic_seed=body.genetic_seed,
                                 resume_from_session_id=body.resume_from_session_id)
    try:
        job_id = await _store().queue_job(user, organisation_id, target_id,
                                          request.model_dump(mode="json"))
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"job_id": job_id, "status": "queued"}


@router.get("/organisations/{organisation_id}/jobs/{job_id}")
async def get_job(organisation_id: str, job_id: str,
                  user: str = Depends(current_user)):
    await _role(user, organisation_id)
    job = await _store().get_job(user, organisation_id, job_id)
    if job is None:
        raise HTTPException(404, "Job not found")
    if job["status"] == "complete" and job["session_id"] and _evidence:
        job["evaluation"] = await _evidence.get(job["session_id"])
    return job


@router.post("/organisations/{organisation_id}/jobs/{job_id}/cancel")
async def cancel_job(organisation_id: str, job_id: str,
                     user: str = Depends(current_user)):
    await _role(user, organisation_id, owner=True)
    if not await _store().cancel_job(user, organisation_id, job_id):
        raise HTTPException(409, "Job is missing or no longer active")
    return {"cancel_requested": True}


@router.get("/organisations/{organisation_id}/jobs")
async def list_jobs(organisation_id: str, user: str = Depends(current_user)):
    await _role(user, organisation_id)
    jobs = await _store().list_jobs(user, organisation_id)
    for job in jobs:
        if not job["session_id"] or _evidence is None:
            continue
        saved = await _evidence.get(job["session_id"])
        report = saved["result"] if saved else None
        if not report or "iterations" not in report:
            continue
        job["summary"] = report_summary(report)
    return {"jobs": jobs}


@router.get("/organisations/{organisation_id}/jobs/{job_id}/report.pdf")
async def download_report(organisation_id: str, job_id: str,
                          user: str = Depends(current_user)):
    await _role(user, organisation_id)
    job = await _store().get_job(user, organisation_id, job_id)
    if not job:
        raise HTTPException(404, "Evaluation not found")
    if not job["session_id"] or _evidence is None:
        raise HTTPException(409, "Assessment is not complete")
    saved = await _evidence.get(job["session_id"])
    if not saved or saved["status"] != "complete" or not saved["result"]:
        raise HTTPException(409, "Assessment is not complete")
    target = next((item for item in await _store().list_targets(user, organisation_id)
                   if item["id"] == job["target_id"]), None)
    from app.platform.pdf_report import build_assessment_pdf
    try:
        content = build_assessment_pdf(saved["result"], target_name=target["name"] if target else "AI agent")
    except ImportError as exc:
        raise HTTPException(503, "PDF support is not installed; install project requirements") from exc
    return Response(content, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="AXIOM-assessment-{job_id[:8]}.pdf"',
        "Cache-Control": "no-store",
    })


async def customer_worker(accounts: AccountStore, runner: PlatformRunner,
                          *, poll_seconds: float = 1.0):
    """Run queued evaluations independently of the submitting browser.

    A process restart marks in-flight jobs interrupted; queued jobs resume.
    The operator can inspect interrupted jobs before resubmission, preventing
    a silent duplicate attack run against a customer endpoint.
    """
    await accounts.interrupt_jobs_after_restart()
    while True:
        job = await accounts.next_job()
        if job is None:
            await asyncio.sleep(poll_seconds)
            continue
        try:
            async def record_progress(details: dict):
                await accounts.update_job_progress(job["id"], details)

            report = await runner.run(PlatformRunRequest.model_validate(job["request"]),
                                      on_progress=record_progress)
            await accounts.finish_job(job["id"], report["session_id"], None)
        except asyncio.CancelledError:
            raise
        except JobCancellationRequested:
            await accounts.finish_job(job["id"], None, "Cancelled by organisation owner")
        except Exception as exc:
            # Provider and HTTP exceptions can contain request URLs, response bodies,
            # and credentials. Never persist their raw text in customer-visible jobs.
            if isinstance(exc, EnvironmentError):
                error = "Evaluation configuration is incomplete; contact the operator"
            elif isinstance(exc, ValueError):
                error = "Target response or evaluation data was invalid; contact the operator"
            else:
                error = "Evaluation stopped before completion; contact the operator"
            await accounts.finish_job(job["id"], None, error)
