from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,PageBreak
from reportlab.lib import colors

def build_full_report(path:Path,a:dict,findings:list,coverage:list,hypotheses:list,limitations:list):
 s=getSampleStyleSheet(); story=[Paragraph(a['name']+' Security Assessment',s['Title']),Paragraph(f"Environment: {a['environment']} | Status: {a['status']}",s['BodyText']),Spacer(1,12),Paragraph('Executive Summary',s['Heading1']),Paragraph(f"The assessment produced {len(findings)} validated finding(s). Conclusions apply only to tested artifacts, targets, roles and states.",s['BodyText']),Paragraph('Validated Findings',s['Heading1'])]
 if not findings:story.append(Paragraph('No candidate met all validation gates.',s['BodyText']))
 for i,f in enumerate(findings,1):story += [Paragraph(f"F-{i:03d} [{f['severity'].upper()}] {f['title']}",s['Heading2']),Paragraph(f.get('description') or '',s['BodyText']),Paragraph('Evidence IDs: '+(f.get('evidence_ids') or '[]'),s['BodyText'])]
 story += [PageBreak(),Paragraph('Coverage',s['Heading1'])]
 data=[['Control','Status','Limitations']]+[[x['control'],x['status'],x['limitations']] for x in coverage]
 t=Table(data,repeatRows=1,colWidths=[160,80,280]);t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#17365D')),('TEXTCOLOR',(0,0),(-1,0),colors.white),('GRID',(0,0),(-1,-1),.3,colors.grey),('VALIGN',(0,0),(-1,-1),'TOP')])) ;story.append(t)
 story += [Spacer(1,10),Paragraph('Limitations',s['Heading1'])]
 for x in limitations:story.append(Paragraph('• '+x,s['BodyText']))
 story += [Paragraph('Technical Hypothesis Appendix',s['Heading1'])]
 for h in hypotheses:story.append(Paragraph(f"{h['class']} - {h['status']}: {h['claim']}",s['BodyText']))
 SimpleDocTemplate(str(path),pagesize=letter).build(story)
