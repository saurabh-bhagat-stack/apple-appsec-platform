from __future__ import annotations
from dataclasses import dataclass,asdict
@dataclass
class Budget:
    max_tool_attempts:int=1000
    max_attempts_per_hypothesis:int=25
    max_repeated_equivalent_attempts:int=3
    max_network_requests:int=5000
    max_model_turns:int=500
    max_model_failures:int=5
    max_no_progress_turns:int=8
@dataclass
class Usage:
    tool_attempts:int=0;network_requests:int=0;model_turns:int=0;model_failures:int=0;no_progress_turns:int=0;tool_failures:int=0

def check(b:Budget,u:Usage)->list[str]:
    x=[]
    for k in ('tool_attempts','network_requests','model_turns','model_failures','no_progress_turns'):
        m=getattr(b,'max_'+k);v=getattr(u,k)
        if v>=m:x.append(f'{k} budget exhausted ({v}/{m})')
    return x
