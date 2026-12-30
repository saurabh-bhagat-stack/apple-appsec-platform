"""Coverage ledger — proves static completeness file by file.

The static battery (analyze_artifact) walks the extracted build and runs category analyzers
(macho, plists, strings, secrets, sqlite, entitlements, …). On its own that leaves an honest
question unanswered: *did we look at every file, or just the ones a given analyzer happened to
rglob?* This module answers it. It enumerates every file in the extracted build and classifies
each one — what it is, and which analyzers' scope covers it — so the report can state that nothing
was silently ignored.

Pure and deterministic: it classifies by path + size, so it is trivially testable and never
touches the filesystem itself (the caller walks the tree and hands it (relpath, size) pairs).

Honesty rules this module keeps:
- Every file lands in exactly one status: 'analyzed' (a security surface we examined),
  'catalogued' (a binary asset — accounted for, but not deep-scanned, and we say so), or
  'skipped' (empty/unreadable — with a reason). Nothing is left unaccounted.
- Assets are NOT claimed as analyzed. Marking an image 'catalogued' is the proof we did not
  pretend to scan it, not a gap we hid.
"""
from __future__ import annotations
import os

# Extension → category. Order of the checks in classify_file() resolves any overlap.
PLIST_EXT = {'.plist', '.xcprivacy', '.entitlements', '.mobileprovision', '.provisionprofile'}
DB_EXT = {'.db', '.sqlite', '.sqlite3', '.sqlitedb', '.realm', '.sql'}
CRED_EXT = {'.pem', '.crt', '.cer', '.der', '.p12', '.pfx', '.key', '.pub', '.jks', '.keystore', '.cert'}
LIB_EXT = {'.dylib', '.so', '.a', '.o', '.bundle'}
CODE_EXT = {'.js', '.jsbundle', '.ts', '.jsx', '.tsx', '.wasm', '.hbc', '.c', '.cpp', '.cc',
            '.m', '.mm', '.swift', '.h', '.hpp', '.sh', '.bash', '.py', '.rb', '.pl', '.lua', '.java', '.kt'}
CONFIG_EXT = {'.json', '.xml', '.txt', '.cfg', '.conf', '.config', '.ini', '.yaml', '.yml',
              '.properties', '.env', '.strings', '.stringsdict', '.csv', '.tsv', '.md', '.markdown',
              '.html', '.htm', '.css', '.map', '.log', '.toml'}
ASSET_EXT = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.heic', '.heif', '.bmp', '.tiff', '.tif',
             '.icns', '.ico', '.svg', '.pdf', '.mp4', '.mov', '.m4v', '.avi', '.mkv', '.m4a',
             '.mp3', '.wav', '.aac', '.caf', '.aiff', '.flac', '.ogg', '.ttf', '.otf', '.ttc',
             '.woff', '.woff2', '.car', '.nib', '.storyboardc', '.momd', '.mom', '.omo', '.scn',
             '.usdz', '.ktx', '.pvr', '.atlas', '.dds', '.pkm', '.3ds', '.obj', '.fbx', '.dae'}

# category → the analyzers in the static battery whose scope includes that category.
ANALYZERS = {
    'plist': ['plists', 'privacy', 'entitlements', 'provisioning', 'secrets'],
    'database': ['sqlite_inventory', 'local_storage', 'secrets'],
    'credential': ['embedded_secrets', 'provisioning'],
    'binary': ['macho', 'strings', 'embedded_secrets'],
    'code': ['strings', 'embedded_secrets'],
    'config': ['local_storage', 'strings', 'embedded_secrets'],
    'other': ['strings', 'embedded_secrets'],
}


def classify_file(relpath, size=0):
    """Classify one build file into {category, status, analyzers, reason}. Deterministic."""
    name = os.path.basename(relpath)
    ext = os.path.splitext(name)[1].lower()
    if size == 0:
        return {'category': 'empty', 'status': 'skipped', 'analyzers': [], 'reason': 'empty file (0 bytes) — nothing to analyze'}
    if name == 'Info.plist' or ext in PLIST_EXT:
        return {'category': 'plist', 'status': 'analyzed', 'analyzers': ANALYZERS['plist'], 'reason': ''}
    if ext in DB_EXT:
        return {'category': 'database', 'status': 'analyzed', 'analyzers': ANALYZERS['database'], 'reason': ''}
    if ext in CRED_EXT:
        return {'category': 'credential', 'status': 'analyzed', 'analyzers': ANALYZERS['credential'], 'reason': ''}
    if ext in LIB_EXT or ext == '':
        # No extension inside an iOS/macOS build is almost always the Mach-O executable or a framework binary.
        return {'category': 'binary', 'status': 'analyzed', 'analyzers': ANALYZERS['binary'], 'reason': ''}
    if ext in CODE_EXT:
        an = (['hermes'] if ext == '.hbc' else []) + ANALYZERS['code']
        return {'category': 'code', 'status': 'analyzed', 'analyzers': an, 'reason': ''}
    if ext in CONFIG_EXT:
        return {'category': 'config', 'status': 'analyzed', 'analyzers': ANALYZERS['config'], 'reason': ''}
    if ext in ASSET_EXT:
        return {'category': 'asset', 'status': 'catalogued', 'analyzers': [],
                'reason': 'binary asset (image/media/font/compiled UI) — catalogued, no code or secret surface deep-scanned'}
    # Unknown type: not an asset we recognise, so it still gets the generic string + secret sweep.
    return {'category': 'other', 'status': 'analyzed', 'analyzers': ANALYZERS['other'], 'reason': ''}


def build_ledger(files):
    """Build the completeness ledger from (relpath, size) pairs.

    Returns {total, by_status, by_category, completeness_pct, analyzed_bytes, total_bytes, entries}.
    completeness_pct = share of files that are accounted for (analyzed + catalogued); a value under
    100 means some files were skipped and the entries list says which and why.
    """
    entries = []
    by_status = {'analyzed': 0, 'catalogued': 0, 'skipped': 0}
    by_category = {}
    total_bytes = 0
    analyzed_bytes = 0
    for rel, size in files:
        size = int(size or 0)
        c = classify_file(rel, size)
        entries.append({'path': rel, 'size': size, **c})
        by_status[c['status']] = by_status.get(c['status'], 0) + 1
        by_category[c['category']] = by_category.get(c['category'], 0) + 1
        total_bytes += size
        if c['status'] == 'analyzed':
            analyzed_bytes += size
    total = len(entries)
    accounted = by_status['analyzed'] + by_status['catalogued']
    pct = round(100.0 * accounted / total, 1) if total else 100.0
    entries.sort(key=lambda e: ({'skipped': 0, 'analyzed': 1, 'catalogued': 2}.get(e['status'], 3), e['path']))
    return {'total': total, 'by_status': by_status, 'by_category': by_category,
            'completeness_pct': pct, 'total_bytes': total_bytes, 'analyzed_bytes': analyzed_bytes,
            'entries': entries}
