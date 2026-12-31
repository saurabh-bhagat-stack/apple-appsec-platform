"""Pydantic request bodies for the HTTP API.

A leaf module (only pydantic + typing) so both `main` and the per-domain route modules can import
these without a cycle, and FastAPI can resolve handler annotations at router-include time whatever
the import order. Response shapes stay inline in the handlers (plain dicts under a `data` key).
"""
from __future__ import annotations
from typing import Any, Literal
from pydantic import BaseModel, Field


class AssessmentCreate(BaseModel):
    name:str=Field(min_length=1,max_length=120); environment:Literal['production','uat','staging','integration','sandbox','unknown']='unknown'; model_name:str=''; provider:str=''; transport:dict[str,Any]={'mode':'direct'}; capability_profile:str='internal_disposable_uat'; scope_hosts:list[str]=[]; preauthorize:bool=False; platform:str='ios'; mode:str=''
class ScopeDecision(BaseModel): target_id:str; decision:Literal['active','passive_only','excluded']
class ScopeConfirm(BaseModel): targets:list[ScopeDecision]; capability_profile:str='internal_disposable_uat'
class HttpProbe(BaseModel): target_id:str; method:str='GET'; path:str=''; headers:dict[str,str]={}; body:Any=None


class DeviceReg(BaseModel):
    host:str; ssh_user:str; password:str; bundle_id:str|None=None; port:int=22
class BundlePick(BaseModel): bundle_id:str
class BypassReport(BaseModel): bypass:Literal['ssl_pinning','jailbreak_detection','frida_attach']


class McpServerReg(BaseModel):
    name:str; url:str; transport:str='http'; token:str|None=None; enabled:bool=True; token_env:str=''
class McpTokenUpdate(BaseModel):
    token:str
class McpTokenEnv(BaseModel):
    token_env:str


class RawRequestImport(BaseModel):
    raw_request:str
    scheme:Literal['http','https']='https'


class ParameterProbeRequest(BaseModel):
    target_id:str
    method:str='POST'
    headers:dict[str,str]={}
    body:dict[str,Any]
    parameter:str
    payload_class:Literal['sqli','nosqli','ssti','traversal','ssrf','cmdi']


class CurlExportRequest(BaseModel):
    method:str
    url:str
    headers:dict[str,str]={}
    body:str|None=None


class ObservationClassifyRequest(BaseModel):
    type:str
    value:Any
    source:str|None=None
    claim:str|None=None


class TargetCheckRequest(BaseModel): target_id:str


class HermesRegisterRequest(BaseModel):
    hbc_version:int
    hbcdump_path:str
    source_ref:str


class AgentSmokeRequest(BaseModel): context:dict[str,Any]={}


class RecoveryRequest(BaseModel):
    side_effect_class:Literal['read_only','idempotent_mutation','non_idempotent_mutation','external_effect']
    idempotency_confirmed:bool=False


class CheckpointRequest(BaseModel):
    kind:Literal['ios_login','mac_install']
    display_name:str


class ToolInvokeRequest(BaseModel):
    arguments:dict[str,Any]={}
    target_id:str|None=None


class StateRequest(BaseModel): platform:Literal['ios','macos']; state:str
