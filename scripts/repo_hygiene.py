from pathlib import Path
import re,sys
ROOT=Path(__file__).resolve().parents[1]
blocked_ext={'.ipa','.p12','.pfx','.pem','.key','.mobileprovision','.har'}
secret_res=[re.compile(r'AIza[0-9A-Za-z_-]{30,}'),re.compile(r'key_live_[0-9A-Za-z]+'),re.compile(r'Bearer\s+[A-Za-z0-9._-]{20,}',re.I)]
problems=[]
for p in ROOT.rglob('*'):
 if not p.is_file() or '.git' in p.parts or '.venv' in p.parts:continue
 if p.suffix.lower() in blocked_ext:problems.append(f'blocked file type: {p.relative_to(ROOT)}');continue
 if p.stat().st_size>2_000_000:continue
 try:t=p.read_text(errors='ignore')
 except:continue
 for r in secret_res:
  if r.search(t):problems.append(f'possible secret in {p.relative_to(ROOT)}: {r.pattern}')
if problems:print('\n'.join(problems));sys.exit(1)
print('Repository hygiene PASS')
