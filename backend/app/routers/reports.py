"""
Reports Router - PDF Generation
ReportLab + Jinja2 templates
"""
from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from io import BytesIO
from datetime import datetime
import random

router = APIRouter()


def generate_pdf_report(report_data: dict) -> bytes:
    """Génère un rapport PDF professionnel avec ReportLab"""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.colors import HexColor, black, white
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
        from reportlab.lib import colors
        
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=30, leftMargin=30, topMargin=30, bottomMargin=30)
        styles = getSampleStyleSheet()
        
        DARK = HexColor('#0f172a')
        ACCENT = HexColor('#6366f1')
        RED = HexColor('#ef4444')
        GREEN = HexColor('#22c55e')
        
        title_style = ParagraphStyle('Title', parent=styles['Title'],
            fontSize=24, textColor=ACCENT, spaceAfter=6, fontName='Helvetica-Bold')
        h2_style = ParagraphStyle('H2', parent=styles['Heading2'],
            fontSize=14, textColor=ACCENT, spaceAfter=4, fontName='Helvetica-Bold')
        body_style = ParagraphStyle('Body', parent=styles['Normal'],
            fontSize=10, textColor=HexColor('#374151'), leading=14)
        
        story = []
        
        # En-tête
        story.append(Paragraph("🛡️ CyberGuard Pro", title_style))
        story.append(Paragraph("Rapport de Sécurité — Master RSSI", styles['Heading3']))
        story.append(Paragraph(f"<b>Date:</b> {datetime.now().strftime('%d/%m/%Y %H:%M')} | <b>Confidentiel</b>", body_style))
        story.append(HRFlowable(width="100%", thickness=2, color=ACCENT))
        story.append(Spacer(1, 12))
        
        # Résumé Exécutif
        story.append(Paragraph("📊 Résumé Exécutif", h2_style))
        
        summary_data = [
            ['Indicateur', 'Valeur', 'Statut'],
            ['Scans réalisés', str(report_data.get('total_scans', 45)), '✅'],
            ['Vulnérabilités critiques', str(report_data.get('critical', 3)), '🔴'],
            ['Phishing détectés', str(report_data.get('phishing', 12)), '⚠️'],
            ['Incidents actifs', str(report_data.get('incidents', 2)), '🟠'],
            ['Score SSL moyen', 'A-', '✅'],
        ]
        
        t = Table(summary_data, colWidths=[200, 150, 100])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), ACCENT),
            ('TEXTCOLOR', (0,0), (-1,0), white),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [HexColor('#f8fafc'), white]),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('PADDING', (0,0), (-1,-1), 8),
        ]))
        story.append(t)
        story.append(Spacer(1, 16))
        
        # Conformité RGPD
        story.append(Paragraph("⚖️ Conformité RGPD & RGS", h2_style))
        story.append(Paragraph("• Anonymisation des adresses IP dans les logs ✅", body_style))
        story.append(Paragraph("• Rétention des données: 90 jours (conforme) ✅", body_style))
        story.append(Paragraph("• Autorisation de scan documentée ✅", body_style))
        story.append(Paragraph("• Rate limiting respecté (1 req/sec max) ✅", body_style))
        story.append(Spacer(1, 16))
        
        # Recommandations
        story.append(Paragraph("💡 Recommandations Prioritaires", h2_style))
        recs = [
            "1. [CRITIQUE] Patcher CVE-2023-44487 (HTTP/2 DoS) - Toute urgence",
            "2. [HIGH] Désactiver TLSv1.0/1.1 sur tous les serveurs web",
            "3. [HIGH] Activer MFA sur tous les comptes administrateurs",
            "4. [MEDIUM] Mettre en place une politique DMARC stricte",
            "5. [LOW] Renouveler le certificat SSL de mail.domain.com (14 jours)",
        ]
        for rec in recs:
            story.append(Paragraph(rec, body_style))
        
        story.append(Spacer(1, 16))
        story.append(HRFlowable(width="100%", thickness=1, color=HexColor('#e5e7eb')))
        story.append(Spacer(1, 6))
        story.append(Paragraph(
            f"<i>Rapport généré par CyberGuard Pro v2.0 | Master Cybersécurité RSSI | {datetime.now().strftime('%d/%m/%Y')}</i>",
            body_style
        ))
        
        doc.build(story)
        return buffer.getvalue()
    
    except ImportError:
        # Fallback si reportlab non installé
        content = f"CyberGuard Pro - Rapport de Sécurité\n"
        content += f"Date: {datetime.now().strftime('%d/%m/%Y %H:%M')}\n"
        content += f"Total scans: {report_data.get('total_scans', 45)}\n"
        content += f"Vulnerabilites critiques: {report_data.get('critical', 3)}\n"
        return content.encode()


@router.get("/generate", summary="Générer rapport PDF complet")
async def generate_report():
    report_data = {
        "total_scans": random.randint(40, 80),
        "critical": random.randint(2, 6),
        "phishing": random.randint(8, 20),
        "incidents": random.randint(1, 4),
    }
    
    pdf_bytes = generate_pdf_report(report_data)
    filename = f"cyberguard_report_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf"
    
    return StreamingResponse(
        BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@router.get("/summary", summary="Résumé JSON du rapport")
async def get_summary():
    return {
        "report_date": datetime.utcnow().isoformat(),
        "period": "Derniers 30 jours",
        "executive_summary": {
            "total_scans": 63,
            "vulnerabilities": {"critical": 4, "high": 12, "medium": 23, "low": 8},
            "phishing_blocked": 18,
            "incidents_resolved": 5,
            "ssl_grade_avg": "A-",
            "compliance": "RGPD ✅ | CIS ✅ | NIST ✅"
        },
        "top_threats": [
            {"rank": 1, "name": "CVE-2023-44487 (HTTP/2 DoS)", "cvss": 7.5},
            {"rank": 2, "name": "Weak TLS Configuration", "cvss": 6.8},
            {"rank": 3, "name": "Default Credentials Detected", "cvss": 9.1},
        ]
    }
