from __future__ import annotations
from dataclasses import dataclass
from typing import Any

GATES=("reproducible_poc","protocol_evidence","impact_verified","in_scope","real_vulnerability","client_reproducible")

@dataclass
class GateResult:
    gate:str
    passed:bool
    reason:str

def evaluate_hypothesis(hypothesis:dict[str,Any], evidence:list[dict[str,Any]], scope_active:bool)->tuple[str,list[GateResult]]:
    facts=hypothesis.get("facts",{})
    results=[
        GateResult("reproducible_poc",bool(facts.get("reproduction")),"Reproduction steps recorded" if facts.get("reproduction") else "Missing reproducible steps"),
        GateResult("protocol_evidence",bool(evidence),"Evidence captured" if evidence else "No request/response or before/after evidence"),
        GateResult("impact_verified",bool(facts.get("confirmed_impact")),"Concrete impact recorded" if facts.get("confirmed_impact") else "Impact not demonstrated"),
        GateResult("in_scope",scope_active,"Target/action is confirmed" if scope_active else "Target/action not confirmed"),
        GateResult("real_vulnerability",bool(facts.get("realistic_attacker_path")),"Realistic attacker path recorded" if facts.get("realistic_attacker_path") else "No realistic attacker path established"),
        GateResult("client_reproducible",bool(facts.get("client_reproducible")),"Independent reproduction criteria recorded" if facts.get("client_reproducible") else "Independent reproducibility not established"),
    ]
    if all(x.passed for x in results): return "validated",results
    if not scope_active or facts.get("expected_behavior") or facts.get("disproven"): return "rejected",results
    return "needs_work",results
