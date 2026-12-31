from __future__ import annotations
import json
from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors

SEV_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'informational': 4}


def _esc(s) -> str:
    return str(s if s is not None else '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _facts_by_title(hypotheses: list) -> dict:
    out = {}
    for h in hypotheses:
        if h.get('status') != 'validated':
            continue
        try:
            out[h.get('title') or h.get('claim')] = json.loads(h['facts']) if h.get('facts') else {}
        except Exception:
            out[h.get('title') or h.get('claim')] = {}
    return out


def build_full_report(path: Path, a: dict, findings: list, coverage: list, hypotheses: list, limitations: list):
    s = getSampleStyleSheet()
    findings = sorted(findings, key=lambda f: SEV_RANK.get((f.get('severity') or 'informational').lower(), 5))
    facts = _facts_by_title(hypotheses)
    counts = {}
    for f in findings:
        counts[f.get('severity', 'informational')] = counts.get(f.get('severity', 'informational'), 0) + 1

    story = [Paragraph(_esc(a['name']) + ' Security Assessment', s['Title']),
             Paragraph(f"Environment: {_esc(a['environment'])} | Status: {_esc(a['status'])} | Capability profile: {_esc(a.get('capability_profile') or 'n/a')}", s['BodyText']),
             Spacer(1, 12), Paragraph('Executive Summary', s['Heading1']),
             Paragraph(f"The assessment produced {len(findings)} validated finding(s). Conclusions apply only to the tested artifacts, targets, roles and runtime states.", s['BodyText'])]
    if counts:
        data = [['Severity', 'Count']] + [[k.title(), str(v)] for k, v in sorted(counts.items(), key=lambda kv: SEV_RANK.get(kv[0].lower(), 5))]
        t = Table(data, colWidths=[160, 80])
        t.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#17365D')), ('TEXTCOLOR', (0, 0), (-1, 0), colors.white), ('GRID', (0, 0), (-1, -1), .3, colors.grey)]))
        story.append(t)

    story += [Spacer(1, 10), Paragraph('Scope Statement', s['Heading1']),
              Paragraph('Testing was limited to the artifacts and targets confirmed in scope for this assessment and to the capability profile named above. Findings were admitted only after passing all six validation gates (reproducible PoC, protocol evidence, verified impact, in-scope, real vulnerability, client-reproducible).', s['BodyText'])]

    story += [Paragraph('Validated Findings', s['Heading1'])]
    if not findings:
        story.append(Paragraph('No candidate met all validation gates in the tested scope.', s['BodyText']))
    for i, f in enumerate(findings, 1):
        fx = facts.get(f.get('title'), {})
        story += [Paragraph(f"F-{i:03d} [{_esc((f.get('severity') or '').upper())}] {_esc(f.get('title'))}", s['Heading2'])]
        if f.get('description'):
            story.append(Paragraph(_esc(f['description']), s['BodyText']))
        for label, key in [('Reproduction', 'reproduction'), ('Confirmed impact', 'confirmed_impact'),
                           ('Attacker path', 'realistic_attacker_path'), ('Client-reproducible', 'client_reproducible')]:
            if fx.get(key):
                story.append(Paragraph(f"<b>{label}:</b> {_esc(fx[key])}", s['BodyText']))
        story.append(Paragraph('<b>Evidence:</b> ' + _esc(f.get('evidence_ids') or '[]'), s['BodyText']))

    story += [PageBreak(), Paragraph('Coverage', s['Heading1'])]
    data = [['Control', 'Status', 'Limitations']] + [[_esc(x['control']), _esc(x['status']), _esc(x['limitations'])] for x in coverage]
    t = Table(data, repeatRows=1, colWidths=[160, 80, 280])
    t.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#17365D')), ('TEXTCOLOR', (0, 0), (-1, 0), colors.white), ('GRID', (0, 0), (-1, -1), .3, colors.grey), ('VALIGN', (0, 0), (-1, -1), 'TOP')]))
    story.append(t)

    story += [Spacer(1, 10), Paragraph('Limitations', s['Heading1'])]
    for x in limitations:
        story.append(Paragraph('• ' + _esc(x), s['BodyText']))

    # Candidate leads, bucketed so the report is not a pile of "please investigate": resolved leads
    # (closed/benign, or carrying a web-search resolution) are separated from the ones still open.
    def _facts(h):
        f = h.get('facts')
        if isinstance(f, str):
            try:
                return json.loads(f)
            except Exception:
                return {}
        return f if isinstance(f, dict) else {}
    resolved, unconfirmed = [], []
    for h in hypotheses:
        if h.get('status') == 'validated':
            continue                       # validated leads are the Findings above
        (resolved if (h.get('status') in ('rejected', 'expected_behavior', 'closed') or _facts(h).get('resolution')) else unconfirmed).append(h)

    story += [Paragraph('Resolved candidates', s['Heading1'])]
    if resolved:
        for h in resolved:
            story.append(Paragraph(f"{_esc(h['class'])} - {_esc(h['status'])}: {_esc(h['claim'])}", s['BodyText']))
            res = _facts(h).get('resolution')
            if isinstance(res, dict):
                cites = ', '.join(res.get('citations') or []) or 'n/a'
                story.append(Paragraph(f"&nbsp;&nbsp;Resolved via {_esc(res.get('method') or 'research')} — query: {_esc(res.get('query') or '')}; sources: {_esc(cites)}", s['BodyText']))
    else:
        story.append(Paragraph('None.', s['BodyText']))

    story += [Paragraph('Unconfirmed — needs investigation', s['Heading1'])]
    if unconfirmed:
        for h in unconfirmed:
            story.append(Paragraph(f"{_esc(h['class'])} - {_esc(h['status'])}: {_esc(h['claim'])}", s['BodyText']))
    else:
        story.append(Paragraph('None — every candidate was validated or resolved.', s['BodyText']))
    SimpleDocTemplate(str(path), pagesize=letter).build(story)
