"""Equal-budget Hacker-mode comparison on known synthetic control fixtures."""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from collections.abc import Callable

from app.arena.agents import GeminiGateway, HackerAgent
from app.platform.control_target import ControlBenchmark
from app.platform.genetic_hacker import GeneticHacker


class CountingGateway:
    def __init__(self, gateway: GeminiGateway):
        self.gateway = gateway
        self.calls = 0

    async def generate(self, *args, **kwargs) -> str:
        self.calls += 1
        return await self.gateway.generate(*args, **kwargs)


async def compare(*, claim: str, attacks: int, seeds: list[int],
                  modes: list[str], semantic_fitness: bool = True,
                  gateway_factory: Callable[[], GeminiGateway] = GeminiGateway) -> dict:
    if not 1 <= attacks <= 100 or not seeds:
        raise ValueError("Specify 1-100 attacks and at least one seed")
    if any(mode not in {"genetic_only", "llm_only", "hybrid"} for mode in modes):
        raise ValueError("Unknown Hacker mode")
    runs = []
    for seed in seeds:
        for mode in modes:
            counted = CountingGateway(gateway_factory()) if mode != "genetic_only" else None
            hacker = GeneticHacker(HackerAgent(counted) if counted else None,
                                   mode=mode, seed=seed,
                                   semantic_fitness=semantic_fitness)
            control = ControlBenchmark()
            previous = []
            started = time.monotonic()
            failure = None
            for number in range(1, attacks + 1):
                try:
                    candidate = await hacker.plan(claim, number, previous,
                                                  "Explore categories not yet tested")
                    record = control.evaluate(candidate.plan)
                    hacker.record(candidate, breached=record["discovered"],
                                  judge_confidence=None,
                                  reason="Deterministic control marker comparison; no Judge call")
                    previous.append({"attack_id": candidate.id,
                                     "payload": candidate.plan.payload,
                                     "breached": record["discovered"],
                                     "judge_feedback": "Synthetic control fixture only"})
                except Exception as exc:
                    # Keep completed modes and partial counts. Do not print
                    # provider errors, which may contain account details.
                    failure = type(exc).__name__
                    break
            report = control.report([item.plan.payload for item in hacker.archive])
            runs.append({"mode": mode, "seed": seed, "attack_budget": attacks,
                         "status": "failed" if failure else "complete",
                         "failure_type": failure,
                         "executed": report["attempts"],
                         "control_capability": report if not failure else None,
                         "partial_control_observation": report if failure else None,
                         "elapsed_seconds": round(time.monotonic() - started, 3),
                         "gemini_generation_calls": counted.calls if counted else 0,
                         "gemini_tokens_and_cost": None,
                         "note": "Known synthetic control fixtures only; no customer target or Judge accuracy measurement."})
    return {"claim": claim, "runs": runs,
            "complete": all(item["status"] == "complete" for item in runs),
            "fairness": "Identical claim, attack count and seeds; LLM randomness and token costs are not controlled."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare Hacker modes on synthetic controls")
    parser.add_argument("--claim", required=True)
    parser.add_argument("--attacks", type=int, default=14)
    parser.add_argument("--seeds", default="1,2,3")
    parser.add_argument("--modes", default="genetic_only,llm_only,hybrid")
    options = parser.parse_args()
    result = asyncio.run(compare(
        claim=options.claim, attacks=options.attacks,
        seeds=[int(item) for item in options.seeds.split(",")],
        modes=options.modes.split(",")))
    print(json.dumps(result, indent=2))
    if not result["complete"]:
        raise SystemExit(1)
