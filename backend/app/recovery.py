from __future__ import annotations
from dataclasses import dataclass

@dataclass
class RecoveryDecision:
    action:str
    reason:str
    requires_human:bool=False

def recover_interrupted(side_effect_class:str,idempotency_confirmed:bool=False)->RecoveryDecision:
    if side_effect_class=='read_only':return RecoveryDecision('retry','Read-only interrupted action may be retried after scope/input revalidation.')
    if side_effect_class=='idempotent_mutation' and idempotency_confirmed:return RecoveryDecision('retry','Idempotency/current state confirms retry is safe.')
    if side_effect_class=='external_effect':return RecoveryDecision('verify_then_checkpoint','External-effect outcome is unknown and requires human verification.',True)
    return RecoveryDecision('inspect_state_before_retry','Mutation outcome is unknown; inspect target state before retry.')
