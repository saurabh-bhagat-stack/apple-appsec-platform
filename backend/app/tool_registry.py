from __future__ import annotations
import inspect,functools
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

def required_param_names(name):
    """Names of the registered tool's required (no-default) parameters, minus any already bound by a
    functools.partial. A tool with none can be driven with empty args; one with unbound required args
    the server has no schema to fill cannot be driven by the autonomous loop."""
    pair=TOOLS.get(name)
    if not pair: return []
    fn=pair[1]; bound=set()
    if isinstance(fn,functools.partial): bound=set(fn.keywords or {}); fn=fn.func
    try: sig=inspect.signature(fn)
    except (ValueError,TypeError): return []
    return [p.name for p in sig.parameters.values()
            if p.name not in bound and p.kind in (p.POSITIONAL_OR_KEYWORD,p.KEYWORD_ONLY) and p.default is p.empty]
