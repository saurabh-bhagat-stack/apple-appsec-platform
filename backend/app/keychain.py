from __future__ import annotations
import sqlite3,shutil,subprocess,tempfile,json,os
from pathlib import Path
from backend.app.engine import ToolResult

def inspect_snapshot(db:Path,out:Path,patterns:list[str])->ToolResult:
    wal=Path(str(db)+'-wal'); shm=Path(str(db)+'-shm')
    if wal.exists() and not shm.exists(): return ToolResult(status='blocked',limitations=['WAL exists but SHM is missing; snapshot rejected as inconsistent'])
    try:
        con=sqlite3.connect(f'file:{db}?mode=ro',uri=True)
        integrity=con.execute('PRAGMA integrity_check').fetchone()[0]
        tables={x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'genp' not in tables:return ToolResult(status='blocked',facts={'integrity':integrity,'tables':sorted(tables)},limitations=['genp table not present'])
        cols={x[1] for x in con.execute('PRAGMA table_info(genp)')}
        wanted=[x for x in ('rowid','acct','svce','agrp','pdmn','tomb') if x in cols]
        rows=[]
        for p in patterns:
            q=f"SELECT {','.join(wanted)} FROM genp WHERE CAST(acct AS TEXT) LIKE ? OR CAST(svce AS TEXT) LIKE ? LIMIT 200"
            for r in con.execute(q,(f'%{p}%',f'%{p}%')):
                rows.append(dict(zip(wanted,[repr(x) if isinstance(x,bytes) else x for x in r])))
        obj={'integrity':integrity,'wal_present':wal.exists(),'shm_present':shm.exists(),'patterns':patterns,'rows':rows}
        out.write_text(json.dumps(obj,indent=2,default=str));return ToolResult(facts={'integrity':integrity,'matched_rows':len(rows),'wal_present':wal.exists()},artifacts=[str(out)])
    except Exception as e:return ToolResult(status='error',limitations=[str(e)])
