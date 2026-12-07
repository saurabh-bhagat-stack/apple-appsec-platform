from __future__ import annotations
import json,shutil,sqlite3,zipfile
from pathlib import Path
from backend.app.engine import ToolResult

def export_assessment(data_dir:Path,assessment_id:str,out:Path,include_raw=False)->ToolResult:
    src=data_dir/'assessments'/assessment_id
    if not src.exists():return ToolResult(status='error',limitations=['assessment directory missing'])
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for p in src.rglob('*'):
            if not p.is_file():continue
            rel=p.relative_to(src)
            if not include_raw and 'evidence/raw' in str(rel):continue
            z.write(p,arcname=str(rel))
    return ToolResult(facts={'archive':str(out),'include_raw':include_raw,'size':out.stat().st_size},artifacts=[str(out)])
