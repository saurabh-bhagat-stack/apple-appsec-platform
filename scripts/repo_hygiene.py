"""Pre-publish secret / blocked-file gate.

Scans only git-TRACKED files (via `git ls-files`), so the operator's local assessment data under
APPLE_APPSEC_DATA / ./data — which is git-ignored and holds real IPAs and the keys found inside analyzed
apps — is never flagged. A line that must legitimately contain a secret-shaped fixture (e.g. a test token)
can opt out with an inline `hygiene:allow` marker.
"""
from pathlib import Path
import re, subprocess, sys

ROOT = Path(__file__).resolve().parents[1]
ALLOW = 'hygiene:allow'
blocked_ext = {'.ipa', '.p12', '.pfx', '.pem', '.key', '.mobileprovision', '.har'}
secret_res = [
    re.compile(r'AIza[0-9A-Za-z_-]{30,}'),
    re.compile(r'key_live_[0-9A-Za-z]+'),
    re.compile(r'Bearer\s+[A-Za-z0-9._-]{20,}', re.I),
]


def tracked_files():
    out = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'],
                         capture_output=True, text=True, check=True).stdout
    return [ROOT / rel for rel in out.split('\0') if rel]


problems = []
try:
    files = tracked_files()
except Exception as e:  # not a git repo / git missing
    print(f'repo_hygiene: cannot list tracked files ({e})')
    sys.exit(2)

for p in files:
    if not p.is_file():
        continue
    if p.suffix.lower() in blocked_ext:
        problems.append(f'blocked file type: {p.relative_to(ROOT)}')
        continue
    if p.stat().st_size > 2_000_000:
        continue
    try:
        text = p.read_text(errors='ignore')
    except Exception:
        continue
    for lineno, line in enumerate(text.splitlines(), 1):
        if ALLOW in line:
            continue
        for r in secret_res:
            if r.search(line):
                problems.append(f'possible secret in {p.relative_to(ROOT)}:{lineno}: {r.pattern}')

if problems:
    print('\n'.join(problems))
    sys.exit(1)
print('Repository hygiene PASS')
