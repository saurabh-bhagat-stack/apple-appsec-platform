from __future__ import annotations
from dataclasses import dataclass,asdict
from typing import Any,Callable

@dataclass(frozen=True)
class ToolDefinition:
    name:str
    version:str
    description:str
    network:bool=False
    scope_required:bool=False
    privilege:str="user"
    side_effect_class:str="read_only"
    timeout_seconds:int=300

TOOLS={}
def register(defn:ToolDefinition, fn:Callable):
    TOOLS[defn.name]=(defn,fn)
def catalog(): return [asdict(x[0]) for x in TOOLS.values()]
def get(name):
    if name not in TOOLS: raise KeyError(f"unknown tool: {name}")
    return TOOLS[name]
