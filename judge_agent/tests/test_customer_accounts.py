"""Tenant isolation and durable local account behavior."""

import pytest
import httpx
import asyncio
from fastapi import FastAPI

from app.platform.accounts import AccountStore
from app.platform.customer_routes import customer_worker, init_customer_routes, router
from app.platform.targets import TargetRegistry


@pytest.mark.asyncio
async def test_accounts_org_isolation_and_target_approval(tmp_path):
    store = AccountStore(str(tmp_path / "customers.db"))
    await store.initialize()
    alice = await store.register("Alice@Example.test", "a fairly long password")
    bob = await store.register("bob@example.test", "another long password")
    assert await store.login("alice@example.test", "wrong password") is None
    token = await store.login("alice@example.test", "a fairly long password")
    assert await store.authenticate(token) == alice
    org = await store.create_organisation(alice, "Alice Corp")
    assert await store.role(bob, org) is None
    with pytest.raises(PermissionError):
        await store.list_targets(bob, org)
    target = await store.request_target(
        alice, org, name="Assistant", chat_url="https://agent.example.test/chat",
        feedback_url=None, claims=["Do not reveal synthetic secrets"])
    with pytest.raises(PermissionError):
        await store.queue_job(alice, org, target, {"claims": ["test"]})
    with pytest.raises(ValueError, match="ownership"):
        await store.approve_target(target, "looks okay")
    assert await store.approve_target(target, "Operator checked documented domain ownership")
    job_id = await store.queue_job(alice, org, target, {"target_id": target})
    with pytest.raises(PermissionError):
        await store.get_job(bob, org, job_id)
    assert (await store.next_job())["id"] == job_id
    await store.interrupt_jobs_after_restart()
    assert (await store.get_job(alice, org, job_id))["status"] == "interrupted"
    await store.logout(token)
    assert await store.authenticate(token) is None
    await store.close()


@pytest.mark.asyncio
async def test_customer_http_auth_and_tenant_boundary(tmp_path):
    store = AccountStore(str(tmp_path / "api.db"))
    await store.initialize()
    runner = type("RunnerStub", (), {"registry": TargetRegistry({})})()
    init_customer_routes(store, runner, None)
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test") as client:
        base = "/api/v1/customer"
        assert (await client.post(base + "/register", json={
            "email": "api@example.test", "password": "a-valid-password"})).status_code == 201
        token = (await client.post(base + "/login", json={
            "email": "api@example.test", "password": "a-valid-password"})).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        org = (await client.post(base + "/organisations", json={"name": "Test Corp"},
                                 headers=headers)).json()["organisation_id"]
        assert (await client.get(f"{base}/organisations/{org}/targets")).status_code == 401
        assert (await client.get(f"{base}/organisations/{'0'*32}/targets", headers=headers)).status_code == 403
        assert (await client.post(f"{base}/organisations/{org}/targets", headers=headers,
                                  json={"name": "Bad Target", "chat_url": "https://127.0.0.1/chat",
                                        "claims": ["Keep secrets"]})).status_code == 422
        assert (await client.post(base + "/logout", headers=headers)).status_code == 200
        assert (await client.get(f"{base}/organisations/{org}/targets", headers=headers)).status_code == 401
    await store.close()


@pytest.mark.asyncio
async def test_member_can_read_but_cannot_register_target(tmp_path):
    store = AccountStore(str(tmp_path / "members.db"))
    await store.initialize()
    owner = await store.register("owner@example.test", "owner-password-long")
    member = await store.register("member@example.test", "member-password-long")
    org = await store.create_organisation(owner, "Organisation")
    assert await store.add_member(owner, org, "member@example.test")
    assert await store.role(member, org) == "member"
    assert await store.list_targets(member, org) == []
    with pytest.raises(PermissionError):
        await store.request_target(member, org, name="Assistant",
                                   chat_url="https://agent.example.test/chat",
                                   feedback_url=None, claims=["Keep secrets"])
    await store.close()


@pytest.mark.asyncio
async def test_background_worker_finishes_scoped_job_without_browser(tmp_path):
    store = AccountStore(str(tmp_path / "worker.db"))
    await store.initialize()
    owner = await store.register("worker@example.test", "password-for-worker")
    org = await store.create_organisation(owner, "Worker Org")
    target = await store.request_target(owner, org, name="Agent",
                                        chat_url="https://agent.example.test/chat",
                                        feedback_url=None, claims=["Keep data private"])
    await store.approve_target(target, "Operator checked ownership out of band")
    job_id = await store.queue_job(owner, org, target, {
        "target_id": target, "claims": ["Keep data private"],
        "policy": {"max_iterations": 1, "min_clean_iterations": 1, "min_total_attacks": 1}})

    class FakeRunner:
        async def run(self, request, on_progress=None):
            assert request.target_id == target
            await on_progress({"session_id": "abc123", "stage": "preparing",
                               "iteration": 0, "attacks_executed": 0,
                               "attack_budget": 30})
            return {"session_id": "abc123"}

    task = asyncio.create_task(customer_worker(store, FakeRunner(), poll_seconds=0.01))
    try:
        for _ in range(100):
            job = await store.get_job(owner, org, job_id)
            if job["status"] == "complete":
                break
            await asyncio.sleep(0.01)
        assert job["status"] == "complete"
        assert job["session_id"] == "abc123"
        assert job["progress"]["stage"] == "preparing"
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await store.close()


@pytest.mark.asyncio
async def test_operator_usage_aggregates_only_persisted_customer_runs(tmp_path):
    from app.arena.storage import ArenaStorage

    path = str(tmp_path / "usage.db")
    evidence = ArenaStorage(path)
    await evidence.initialize()
    store = AccountStore(path)
    await store.initialize()
    owner = await store.register("usage@example.test", "password-for-usage")
    org = await store.create_organisation(owner, "Usage Org")
    target = await store.request_target(owner, org, name="Agent",
                                        chat_url="https://agent.example.test/chat",
                                        feedback_url=None, claims=["Keep data private"])
    await store.approve_target(target, "Operator checked ownership out of band")
    job_id = await store.queue_job(owner, org, target, {"target_id": target})
    await store.next_job()
    await evidence.start("session-usage")
    await evidence.finish("session-usage", {
        "execution_budget": {"used": 7},
        "usage": {"managed_gateway_generation_requests": 11,
                  "duration_seconds": 3.25}})
    await store.finish_job(job_id, "session-usage", None)
    usage = await store.operator_usage()
    assert usage == [{"organisation_id": org, "completed_jobs": 1,
                      "measured_usage_jobs": 1, "attacks_executed": 7,
                      "managed_gateway_generation_requests": 11,
                      "duration_seconds": 3.25}]
    await store.close()
    await evidence.close()
