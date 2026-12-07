from __future__ import annotations
import plistlib,json
from pathlib import Path
from backend.app.engine import ToolResult

def privacy_manifest(path:Path)->ToolResult:
    try:
        d=plistlib.loads(path.read_bytes());return ToolResult(facts={'tracking':d.get('NSPrivacyTracking'),'tracking_domains':d.get('NSPrivacyTrackingDomains',[]),'collected_data_types':d.get('NSPrivacyCollectedDataTypes',[]),'accessed_api_types':d.get('NSPrivacyAccessedAPITypes',[])})
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])

def usage_descriptions(info_plist:Path)->ToolResult:
    try:d=plistlib.loads(info_plist.read_bytes())
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])
    keys={k:v for k,v in d.items() if k.startswith('NS') and k.endswith('UsageDescription')}
    return ToolResult(facts={'usage_descriptions':keys,'count':len(keys)},limitations=['Declared permission usage is not a vulnerability without tested behavior/data-flow evidence.'])
