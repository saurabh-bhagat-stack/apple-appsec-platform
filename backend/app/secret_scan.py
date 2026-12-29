from __future__ import annotations
import json, re
from pathlib import Path
from backend.app.engine import ToolResult

# high-signal provider key / private-key patterns; kept deliberately narrow so matches are
# candidate-worthy on their own (the broad keyword sweep lives in local_checks.scan_text_storage).
PATTERNS = {
    'aws_access_key_id': re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
    'google_api_key': re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b'),
    'slack_token': re.compile(r'\bxox[baprs]-[0-9A-Za-z-]{10,}\b'),
    'stripe_live_key': re.compile(r'\bsk_live_[0-9a-zA-Z]{16,}\b'),
    'github_token': re.compile(r'\bgh[pousr]_[0-9A-Za-z]{36,}\b'),
    'private_key_block': re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'),
}
_SKIP_SUFFIX = {'.png', '.jpg', '.jpeg', '.gif', '.pdf', '.car', '.nib', '.ttf', '.otf', '.icns'}


def secret_material_scan(root: Path, out: Path, max_bytes=20_000_000) -> ToolResult:
    hits = []
    for p in root.rglob('*'):
        if not p.is_file() or p.suffix.lower() in _SKIP_SUFFIX:
            continue
        try:
            if p.stat().st_size > max_bytes:
                continue
            text = p.read_text(errors='ignore')
        except Exception:
            continue
        found = sorted({k for k, pat in PATTERNS.items() if pat.search(text)})
        if found:
            hits.append({'path': str(p.relative_to(root)), 'kinds': found})
    out.write_text(json.dumps(hits, indent=2))
    return ToolResult(facts={'secret_candidates': len(hits), 'items': hits}, artifacts=[str(out)],
                      limitations=['High-signal pattern matches; confirm the material is live (not a test/public value) and grants unauthorized access before treating it as a finding.'])
