from __future__ import annotations
import json, uuid
from dataclasses import dataclass, asdict
from typing import Any, Literal

PHASES=['INGEST','PREFLIGHT','PASSIVE_RECON','PROFILE','DISCOVER_TARGETS','WAIT_SCOPE','PLAN','ORIENT','HYPOTHESIZE','SELECT_ACTION','ACT','OBSERVE','REASON','VALIDATE','COVERAGE_REVIEW','CORRELATE','REPORT','COMPLETE']

@dataclass
class GraphState:
    assessment_id:str
    run_id:str
    phase:str='PLAN'
    loop_iteration:int=0
    current_objective:str|None=None
    current_tool_run_id:str|None=None
    open_hypothesis_ids:list[str]|None=None
    closed_hypothesis_ids:list[str]|None=None
    completed_tool_fingerprints:list[str]|None=None
    coverage_gap_ids:list[str]|None=None
    human_checkpoint_id:str|None=None
    status:str='running'
    last_error:dict|None=None
    usage:dict|None=None
    recent_observations:list|None=None   # rolling redacted digests of what recent tools actually returned
    chain:list|None=None                 # ordered step ledger for the current objective (tool + reason + key_facts)
    def to_json(self):return json.dumps(asdict(self))
    @classmethod
    def from_json(cls,s):return cls(**json.loads(s))

def next_phase(state:GraphState,event:str)->GraphState:
    transitions={
      ('PLAN','planned'):'ORIENT',('ORIENT','oriented'):'HYPOTHESIZE',('HYPOTHESIZE','hypothesis_ready'):'SELECT_ACTION',
      ('SELECT_ACTION','action_ready'):'ACT',('ACT','tool_started'):'OBSERVE',('OBSERVE','evidence_ready'):'REASON',
      ('REASON','reasoned'):'VALIDATE',('VALIDATE','continue'):'ORIENT',('VALIDATE','coverage_review'):'COVERAGE_REVIEW',
      ('COVERAGE_REVIEW','correlate'):'CORRELATE',('CORRELATE','report'):'REPORT',('REPORT','complete'):'COMPLETE'}
    if event=='checkpoint':state.status='paused';state.human_checkpoint_id=f'CHK-{uuid.uuid4()}';return state
    if event=='cancel':state.status='cancelled';return state
    key=(state.phase,event)
    if key not in transitions:raise ValueError(f'invalid graph transition {key}')
    state.phase=transitions[key];state.loop_iteration+=1
    if state.phase=='COMPLETE':state.status='complete'
    return state
