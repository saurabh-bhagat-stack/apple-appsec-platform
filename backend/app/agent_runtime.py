from __future__ import annotations
import json, time
from typing import Any
from backend.app.engine import OllamaPentester
from backend.app.budgets import Budget,Usage,check

class AgentRuntime:
    def __init__(self, model:str, ollama_url:str, budget:Budget|None=None):
        self.model=OllamaPentester(ollama_url,model); self.budget=budget or Budget(); self.usage=Usage(); self.last_fingerprint=None; self.repeat_count=0
    async def next(self,context:dict[str,Any]):
        exhausted=check(self.budget,self.usage)
        if exhausted:return {'status':'budget_exhausted','reasons':exhausted}
        self.usage.model_turns+=1
        try:d=await self.model.decide({**context,'remaining_budget':{'limits':self.budget.__dict__,'usage':self.usage.__dict__}})
        except Exception as e:
            self.usage.model_failures+=1;return {'status':'model_error','error':str(e)}
        fp=json.dumps({'tool':d.tool_name,'args':d.typed_arguments,'payload':d.payload_or_mutation},sort_keys=True,default=str)
        if fp==self.last_fingerprint:self.repeat_count+=1
        else:self.repeat_count=0;self.last_fingerprint=fp
        if self.repeat_count>=self.budget.max_repeated_equivalent_attempts:
            return {'status':'no_progress','decision':d.model_dump(),'reason':'Equivalent action repetition limit reached'}
        return {'status':'decision','decision':d.model_dump()}
