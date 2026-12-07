from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
from reportlab.lib import colors

def build_pdf(path:Path,assessment:dict,findings:list[dict],coverage:list[dict],limitations:list[str]):
    s=getSampleStyleSheet(); story=[Paragraph(assessment['name']+' Security Assessment',s['Title']),Paragraph('Environment: '+assessment['environment'],s['BodyText']),Spacer(1,12),Paragraph('Validated Findings',s['Heading1'])]
    if not findings:story.append(Paragraph('No findings met all validation gates in the tested scope.',s['BodyText']))
    for f in findings:
        story += [Paragraph(f"{f['severity']} - {f['title']}",s['Heading2']),Paragraph(f.get('description') or '',s['BodyText'])]
    story += [Spacer(1,8),Paragraph('Coverage and Limitations',s['Heading1'])]
    for x in limitations:story.append(Paragraph('• '+x,s['BodyText']))
    SimpleDocTemplate(str(path),pagesize=letter).build(story)
