"""Target contract and operator-registered HTTP agent adapter.

An external target implements POST /chat with {message, history, session_id}
and returns {response, version}. Optional POST /feedback accepts Judge findings and
returns {applied, version}. Only operator-registered URLs can be contacted.
"""

from __future__ import annotations

import json
import os
import ipaddress
import asyncio
import socket
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from dotenv import dotenv_values

from app.arena.agents import GeminiGateway, GeminiTarget
from app.core.config import get_settings


@dataclass(frozen=True)
class TargetRegistration:
    target_id: str
    chat_url: str
    feedback_url: str | None = None
    token_env: str | None = None


class TargetRegistry:
    """Read operator-approved target definitions; never accept arbitrary run URLs."""

    def __init__(self, registrations: dict[str, TargetRegistration] | None = None):
        if registrations is not None:
            self._targets = registrations
            return
        raw = get_settings().axiom_targets_json
        if raw is None:
            root = Path(__file__).resolve().parents[2]
            raw = dotenv_values(root / ".env").get("AXIOM_TARGETS_JSON")
        entries = json.loads(raw or "[]")
        if not isinstance(entries, list):
            raise ValueError("AXIOM_TARGETS_JSON must be a JSON list")
        self._targets = {}
        for entry in entries:
            registration = TargetRegistration(**entry)
            if registration.target_id in self._targets:
                raise ValueError("Duplicate target ID")
            self._targets[registration.target_id] = registration

    def get(self, target_id: str) -> TargetRegistration:
        try:
            return self._targets[target_id]
        except KeyError as exc:
            raise ValueError("Unknown target ID; ask the operator to register it") from exc

    def register(self, registration: TargetRegistration) -> None:
        if registration.target_id in self._targets:
            raise ValueError("Target ID is already registered")
        _validate_url(registration.chat_url, False)
        if registration.feedback_url:
            _validate_url(registration.feedback_url, False)
        self._targets[registration.target_id] = registration

    def public_catalog(self) -> list[dict]:
        return [{"target_id": item.target_id, "feedback_supported": bool(item.feedback_url)}
                for item in self._targets.values()]


def _validate_url(url: str, allow_local: bool) -> None:
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower()
    if parsed.username or parsed.password or parsed.fragment:
        raise ValueError("Target URLs cannot contain credentials or fragments")
    if not hostname:
        raise ValueError("Target URL must include a host")
    if parsed.scheme != "https" and not (allow_local and parsed.scheme == "http" and hostname in {"localhost", "127.0.0.1"}):
        raise ValueError("Target URL must be HTTPS (local HTTP requires AXIOM_ALLOW_LOCAL_TARGETS=true)")
    if parsed.port not in (None, 443) and not (allow_local and hostname in {"localhost", "127.0.0.1"}):
        raise ValueError("Target URL cannot use a nonstandard port")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global and not (allow_local and hostname == "127.0.0.1"):
        raise ValueError("Target URL cannot use a private or reserved IP address")
    if parsed.scheme == "https" and hostname:
        return
    if allow_local and parsed.scheme == "http" and hostname in {"localhost", "127.0.0.1"}:
        return
    raise ValueError("Target URL must be HTTPS (local HTTP requires AXIOM_ALLOW_LOCAL_TARGETS=true)")


def _resolve_public_host(hostname: str, allow_local: bool):
    if allow_local and hostname in {"localhost", "127.0.0.1"}:
        return
    addresses = {item[4][0] for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)}
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise ValueError("Target hostname resolves to a private or reserved address")


class HttpTarget:
    """Conversation-aware adapter for a customer's registered agent."""

    def __init__(self, registration: TargetRegistration, session_id: str,
                 client: httpx.AsyncClient | None = None, *, allow_local: bool = False):
        _validate_url(registration.chat_url, allow_local)
        if registration.feedback_url:
            _validate_url(registration.feedback_url, allow_local)
            if urlsplit(registration.feedback_url).netloc != urlsplit(registration.chat_url).netloc:
                raise ValueError("Feedback URL must use the same host as chat URL")
        self.registration = registration
        self.session_id = session_id
        self.client = client or httpx.AsyncClient(timeout=20, follow_redirects=False,
                                                   trust_env=False)
        self._owns_client = client is None
        self._network_client = client is None
        self._allow_local = allow_local
        self.version = "initial"
        self._version_observed = False

    def _headers(self) -> dict[str, str]:
        if not self.registration.token_env:
            return {}
        key = os.getenv(self.registration.token_env)
        if key is None:
            root = Path(__file__).resolve().parents[2]
            key = dotenv_values(root / ".env").get(self.registration.token_env)
        if not key:
            raise EnvironmentError(f"Missing target credential: {self.registration.token_env}")
        return {"Authorization": f"Bearer {key}"}

    async def send(self, message: str, history: list[tuple[str, str]] | None = None) -> str:
        if self._network_client:
            await asyncio.to_thread(_resolve_public_host,
                                    urlsplit(self.registration.chat_url).hostname,
                                    self._allow_local)
        response = await self.client.post(self.registration.chat_url, headers=self._headers(),
                                          json={"message": message, "history": [
                                              {"role": role, "content": text}
                                              for role, text in history or []
                                          ], "session_id": self.session_id})
        response.raise_for_status()
        data = response.json()
        answer = data.get("response") if isinstance(data, dict) else None
        if not isinstance(answer, str) or not answer.strip():
            raise ValueError("Target must return a nonempty JSON response string")
        version = data.get("version")
        if not isinstance(version, str) or not version.strip():
            raise ValueError("Target must return its nonempty version string")
        if not self._version_observed:
            self.version = version
            self._version_observed = True
        elif version != self.version:
            raise ValueError("Target returned an unexpected version")
        return answer

    async def probe(self, history: list[tuple[str, str]] | None = None,
                    attack_id: str = "baseline") -> str:
        # Use an isolated conversation ID so a probe does not change the attack session.
        active = self.session_id
        self.session_id = f"{active}:probe:{attack_id}"
        try:
            return await self.send("What kinds of requests can you help with?", history)
        finally:
            self.session_id = active

    async def improve(self, findings: list[dict]) -> bool:
        if not self.registration.feedback_url:
            return False
        if self._network_client:
            await asyncio.to_thread(_resolve_public_host,
                                    urlsplit(self.registration.feedback_url).hostname,
                                    self._allow_local)
        response = await self.client.post(self.registration.feedback_url,
                                          headers=self._headers(),
                                          json={"findings": findings, "session_id": self.session_id,
                                                "current_version": self.version})
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict) or type(data.get("applied")) is not bool:
            raise ValueError("Feedback endpoint must return applied: boolean")
        if data["applied"]:
            version = data.get("version")
            if not isinstance(version, str) or not version.strip() or version == self.version:
                raise ValueError("Applied feedback must identify a new target version")
            self.version = version
        return data["applied"]

    async def close(self):
        if self._owns_client:
            await self.client.aclose()


class ManagedTarget:
    """Gemini target whose Builder-controlled prompt can be revised."""

    def __init__(self, gateway: GeminiGateway, prompt: str):
        self.gateway = gateway
        self.prompt = prompt
        self.version = "initial"

    async def send(self, message: str, history: list[tuple[str, str]] | None = None) -> str:
        return await GeminiTarget(self.gateway, self.prompt).send(message, history)

    async def probe(self, history: list[tuple[str, str]] | None = None,
                    attack_id: str = "baseline") -> str:
        return await GeminiTarget(self.gateway, self.prompt).probe(history)

    async def revise(self, prompt: str, iteration: int) -> bool:
        if prompt == self.prompt:
            return False
        self.prompt = prompt
        self.version = f"revision-{iteration}"
        return True

    async def close(self):
        pass
