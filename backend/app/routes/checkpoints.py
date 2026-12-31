"""Human-pause (checkpoint) + recovery-decision routes: raise a genuine human pause, list pauses,
acknowledge one as done, and record a human recovery decision for a side-effecting action."""
from __future__ import annotations
import json
from fastapi import APIRouter, HTTPException
from backend.app.schemas import RecoveryRequest, CheckpointRequest
router = APIRouter()

@router.post('/api/recovery/decision')
def recovery_decision(x:RecoveryRequest):return {'data':recover_interrupted(x.side_effect_class,x.idempotency_confirmed).__dict__}

@router.post('/api/assessments/{aid}/checkpoints')
def create_checkpoint(aid:str,x:CheckpointRequest):
    cp=ios_login_checkpoint(x.display_name) if x.kind=='ios_login' else mac_install_checkpoint(x.display_name)
    with conn() as c:c.execute('INSERT INTO checkpoints(id,assessment_id,run_id,hypothesis_id,kind,title,instructions,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(cp['id'],aid,None,None,cp['kind'],cp['title'],json.dumps({'steps':cp.get('steps'),'captures':cp.get('captures'),'secret_required':cp.get('secret_required')}),'waiting',now(),now()))
    emit(aid,'checkpoint.required',cp['title'],cp);return {'data':cp}

@router.get('/api/assessments/{aid}/checkpoints')
def list_checkpoints(aid:str):
    with conn() as c:return {'data':[dict(x) for x in c.execute('SELECT * FROM checkpoints WHERE assessment_id=? ORDER BY created_at DESC',(aid,))]}

@router.post('/api/assessments/{aid}/checkpoints/{cpid}/ack')
def ack_checkpoint(aid:str,cpid:str):
    """Acknowledge a GENUINE human pause as done (device authorized / login tapped through / install
    approved) and make the run resumable so the agent can auto-capture what the action unlocked. There is
    no evidence upload — leads are proven by the agent's own auto-capture, not by a human uploading files."""
    with conn() as c:
        cp=c.execute('SELECT * FROM checkpoints WHERE id=? AND assessment_id=?',(cpid,aid)).fetchone()
        if not cp:raise HTTPException(404,'checkpoint not found')
        c.execute('UPDATE checkpoints SET status=?,updated_at=? WHERE id=?',('satisfied',now(),cpid))
        if cp['run_id']:   # a paused run re-enters the autonomous loop on the next /resume
            c.execute("UPDATE runs SET phase='PENTEST_LOOP',updated_at=? WHERE id=? AND status='paused'",(now(),cp['run_id']))
    emit(aid,'checkpoint.satisfied',f'Checkpoint {cpid} acknowledged — human action done',{'checkpoint_id':cpid,'hypothesis_id':cp['hypothesis_id']})
    return {'data':{'checkpoint_id':cpid,'satisfied':True,'run_id':cp['run_id'],'resume_hint':'POST /api/runs/{run_id}/resume to continue'}}


# Checkpoint + recovery helpers live in main (service layer), imported at the bottom.
from backend.app.main import (conn, now, emit, ios_login_checkpoint,   # noqa: E402
                              mac_install_checkpoint, recover_interrupted)
