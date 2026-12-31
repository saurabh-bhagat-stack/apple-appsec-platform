"""System + configuration routes: health, model providers/models, default-model config."""
from __future__ import annotations
import os, shutil
from urllib.request import urlopen
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from backend.app import providers as _providers
from backend.app.db import DATA, DB

router = APIRouter()


@router.get('/api/system/health')
def health():
    tools={x:shutil.which(x) for x in ['git','python3','node','npm','codesign','otool','security','xcrun','pkgutil','hdiutil','xar','sqlite3','ssh','scp']}
    ollama=False
    try:
        with urlopen(os.getenv('OLLAMA_URL','http://127.0.0.1:11434')+'/api/tags',timeout=2) as r: ollama=r.status==200
    except: pass
    return {'status':'ok','data_dir':str(DATA),'database':str(DB),'ollama':ollama,'tools':tools}


@router.get('/api/providers')
def list_model_providers():
    return {'data':_providers.list_providers()}


@router.get('/api/models')
def models(provider:str=''):
    pname=provider or default_provider()
    p=_providers.get(pname)
    if not p:raise HTTPException(404,f'unknown provider {pname!r}')
    return {'data':{'provider':pname,'label':p.label,'runnable':p.runnable,'available':p.available(),'models':p.list_models()}}


@router.get('/api/config')
def get_config():
    return {'data':{'default_provider':default_provider(),'default_model':default_model()}}


class DefaultModel(BaseModel):
    provider:str; model:str


@router.put('/api/config/default-model')
def set_default_model(x:DefaultModel):
    p=_providers.get(x.provider)
    if not p:raise HTTPException(404,f'unknown provider {x.provider!r}')
    if not x.model.strip():raise HTTPException(400,'model is required')
    cfg_set('default_provider',x.provider); cfg_set('default_model',x.model.strip())
    return {'data':{'default_provider':x.provider,'default_model':x.model.strip()}}


# Domain helpers live in main (service layer, not yet extracted). Imported at the *bottom*, after
# the router and handlers are defined, so this module can be imported before main without the
# include step racing an undefined `router`. Handler bodies look these names up at call time.
from backend.app.main import cfg_set, default_model, default_provider   # noqa: E402
