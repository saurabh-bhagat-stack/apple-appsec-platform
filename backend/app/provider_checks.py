from __future__ import annotations
import httpx
from backend.app.engine import ToolResult

async def google_maps_geocode_key(key:str,proxy=None)->ToolResult:
 try:
  async with httpx.AsyncClient(proxy=proxy,timeout=20) as c:r=await c.get('https://maps.googleapis.com/maps/api/geocode/json',params={'address':'New York','key':key})
  j=r.json();return ToolResult(facts={'status':j.get('status'),'error_message':j.get('error_message'),'http_status':r.status_code,'usable':j.get('status')=='OK'},limitations=['A denied/disabled API does not establish the key restriction policy for other Google services.'])
 except Exception as e:return ToolResult(status='error',limitations=[str(e)])

async def firebase_auth_config(key:str,proxy=None)->ToolResult:
 try:
  async with httpx.AsyncClient(proxy=proxy,timeout=20) as c:r=await c.post('https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri',params={'key':key},json={'identifier':'nonexistent-static-test@example.invalid','continueUri':'https://localhost'})
  try:j=r.json()
  except:j={'raw':r.text[:5000]}
  return ToolResult(facts={'http_status':r.status_code,'response':j},limitations=['Configuration errors do not by themselves prove whether the Firebase client key is unrestricted.'])
 except Exception as e:return ToolResult(status='error',limitations=[str(e)])
