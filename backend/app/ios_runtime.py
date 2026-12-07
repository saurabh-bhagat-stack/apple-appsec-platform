from __future__ import annotations
import shlex,subprocess,shutil,tempfile,os
from pathlib import Path
from backend.app.engine import ToolResult

def keychain_copy_commands(destination='/var/mobile/kc-snapshot'):
    return [f'rm -rf {shlex.quote(destination)} && mkdir -p {shlex.quote(destination)}',f'cp /private/var/Keychains/keychain-2.db* {shlex.quote(destination)}/',f'chown -R mobile:mobile {shlex.quote(destination)}',f'chmod 600 {shlex.quote(destination)}/*',f'ls -lah {shlex.quote(destination)}']

def validate_keychain_set(directory:Path)->ToolResult:
    db=directory/'keychain-2.db';wal=directory/'keychain-2.db-wal';shm=directory/'keychain-2.db-shm'
    if not db.exists():return ToolResult(status='blocked',limitations=['keychain-2.db missing'])
    if wal.exists() and not shm.exists():return ToolResult(status='blocked',limitations=['WAL exists but SHM missing'])
    return ToolResult(facts={'db':str(db),'wal':str(wal) if wal.exists() else None,'shm':str(shm) if shm.exists() else None,'complete_set':True})
