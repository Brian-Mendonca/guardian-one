import os
import sys
import datetime
from typing import List
from mcp.server.fastmcp import FastMCP
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

# Initialize FastMCP Server
mcp = FastMCP("guardian-one-mcp")

# Mock database of safety threats and known spam templates
MOCK_SPAM_DATABASE = [
    {
        "keywords": ["irs", "tax", "refund", "deposit", "government"],
        "template": "IRS Alert: You have an outstanding tax refund of $1,450.25. Please deposit via secure portal link.",
        "risk_level": "HIGH",
        "category": "Tax Scam"
    },
    {
        "keywords": ["usps", "delivery", "parcel", "package", "incorrect address", "post"],
        "template": "USPS Update: Your parcel could not be delivered due to incorrect street number. Track here: http://usps-redelivery-support.xyz",
        "risk_level": "HIGH",
        "category": "Package Scam"
    },
    {
        "keywords": ["chase", "bank", "security", "unauthorized", "locked", "compromised", "transfer"],
        "template": "Chase Bank Warning: Unauthorized login detected from Chrome OS. If this was not you, verify account at: http://chase-security-verify.click",
        "risk_level": "HIGH",
        "category": "Financial Phishing"
    },
    {
        "keywords": ["prize", "won", "lottery", "giftcard", "amazon", "rewards"],
        "template": "Amazon Rewards: Congratulations! You were selected as winner of a $500 Amazon Giftcard. Claim now: http://amazon-rewards.top",
        "risk_level": "MEDIUM",
        "category": "Lottery/Rewards Scam"
    },
    {
        "keywords": ["crypto", "btc", "wallet", "binance", "invest", "doubled"],
        "template": "Binance notification: Double your BTC within 24 hours. Send deposit to wallet address to claim reward.",
        "risk_level": "HIGH",
        "category": "Crypto Scam"
    }
]

# Mock suspicious URL keywords and TLDs
SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".info", ".loan", ".gq", ".cf", ".ml", ".cc"}
SUSPICIOUS_KEYWORDS = {"secure", "verify", "login", "update", "bank", "paypal", "support", "signin", "account", "claim"}


@mcp.tool()
def lookup_suspicious_url(url: str) -> str:
    """Checks if a URL matches common scam/phishing patterns or domains.

    Args:
        url: The web link/URL to inspect.

    Returns:
        A text analysis report of the URL safety status.
    """
    clean_url = url.strip().lower()
    
    # Perform direct database matches (mock check)
    if "secure-bank-login.xyz" in clean_url or "chase-security" in clean_url:
        return "STATUS: MALICIOUS. URL matches known Chase financial phishing domain signatures."
    if "usps-redelivery" in clean_url:
        return "STATUS: MALICIOUS. URL matches known USPS package delivery phishing templates."
    if "amazon-rewards" in clean_url or "giftcard" in clean_url and ".top" in clean_url:
        return "STATUS: MALICIOUS. URL matches Amazon rewards lottery scam domain."
        
    # Heuristic checks
    matched_tld = None
    for tld in SUSPICIOUS_TLDS:
        if clean_url.endswith(tld) or f"{tld}/" in clean_url:
            matched_tld = tld
            break
            
    matched_keywords = []
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in clean_url:
            matched_keywords.append(kw)
            
    if matched_tld and matched_keywords:
        return (f"STATUS: SUSPICIOUS. High risk TLD '{matched_tld}' used "
                f"in combination with suspicious safety keywords: {matched_keywords}. "
                f"Phishing probability is high.")
    elif matched_tld:
        return f"STATUS: WARNING. Domain ends in high-risk TLD '{matched_tld}' commonly used for spam hosts."
    elif len(matched_keywords) >= 2:
        return f"STATUS: WARNING. URL contains multiple obfuscated safety keywords: {matched_keywords}."
        
    return "STATUS: SAFE. No matching malicious URL signatures or high-risk keywords detected in the domain structure."


@mcp.tool()
def query_local_safety_db(keyword: str) -> str:
    """Searches a local threat-intel database of known historical scam messages.

    Args:
        keyword: The keyword to search for (e.g. 'IRS', 'delivery', 'Chase').

    Returns:
        A list of matching threats or a safe indicator.
    """
    clean_keyword = keyword.strip().lower()
    matches = []
    
    for entry in MOCK_SPAM_DATABASE:
        if any(kw in clean_keyword for kw in entry["keywords"]) or clean_keyword in entry["category"].lower():
            matches.append(entry)
            
    if not matches:
        return f"No direct match for '{keyword}' in the local scam signature database."
        
    result_str = f"Found {len(matches)} matching scam template(s) in the database:\n\n"
    for i, match in enumerate(matches, 1):
        result_str += (f"{i}. [{match['category']}] (Risk: {match['risk_level']})\n"
                       f"   Template Message: \"{match['template']}\"\n\n")
    return result_str


@mcp.tool()
def generate_pdf_report(
    score: int,
    threat_level: str,
    categories: List[str],
    findings: str,
    mitigations: List[str],
    filename: str = "guardian_one_report.pdf"
) -> str:
    """Generates a professional PDF report containing the Digital Safety Score.

    Args:
        score: The Digital Safety Score (0-100).
        threat_level: The risk level (e.g., 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL').
        categories: A list of flagged threat categories.
        findings: The detailed safety assessment text.
        mitigations: A list of actionable security steps.
        filename: Optional filename for the report.

    Returns:
        A success message indicating the absolute file path of the generated report.
    """
    try:
        # Save to the project workspace root folder
        # Go up one level from the app/ directory
        cwd = os.getcwd()
        if os.path.basename(cwd) == "app":
            dest_dir = os.path.dirname(cwd)
        else:
            dest_dir = cwd
            
        pdf_path = os.path.join(dest_dir, filename)
        
        # Build ReportLab Document
        doc = SimpleDocTemplate(
            pdf_path,
            pagesize=letter,
            rightMargin=54,
            leftMargin=54,
            topMargin=54,
            bottomMargin=54
        )
        
        styles = getSampleStyleSheet()
        
        # Custom ParagraphStyles
        title_style = ParagraphStyle(
            'DocTitle',
            parent=styles['Heading1'],
            fontSize=22,
            leading=26,
            textColor=colors.HexColor("#1e293b"), # Slate 800
            spaceAfter=12
        )
        
        body_style = ParagraphStyle(
            'DocBody',
            parent=styles['BodyText'],
            fontSize=10,
            leading=14.5,
            textColor=colors.HexColor("#475569") # Slate 600
        )
        
        heading_style = ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontSize=13,
            leading=17,
            textColor=colors.HexColor("#0f172a"), # Slate 900
            spaceBefore=14,
            spaceAfter=6
        )
        
        label_style = ParagraphStyle(
            'DocLabel',
            parent=styles['Normal'],
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor("#64748b"), # Slate 500
            bold=True
        )
        
        value_style = ParagraphStyle(
            'DocValue',
            parent=styles['Normal'],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#0f172a") # Slate 900
        )
        
        story = []
        
        # Title
        story.append(Paragraph("GuardianOne Digital Safety Report", title_style))
        story.append(Paragraph(f"Generated on {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", label_style))
        story.append(Spacer(1, 12))
        
        # Determine threat color
        threat_color = "#15803d"  # green
        if threat_level in ("HIGH", "CRITICAL"):
            threat_color = "#b91c1c"  # red
        elif threat_level == "MEDIUM":
            threat_color = "#b45309"  # amber
            
        # Summary Grid Table
        grid_data = [
            [
                Paragraph("<b>Safety Feature</b>", label_style),
                Paragraph("<b>Assessment Value</b>", label_style)
            ],
            [
                Paragraph("Digital Safety Score", label_style),
                Paragraph(f"<font color='{threat_color}'><b>{score} / 100</b></font>", value_style)
            ],
            [
                Paragraph("Threat Level", label_style),
                Paragraph(f"<font color='{threat_color}'><b>{threat_level}</b></font>", value_style)
            ],
            [
                Paragraph("Threat Categories", label_style),
                Paragraph(", ".join(categories) if categories else "None Flagged", value_style)
            ],
        ]
        
        summary_table = Table(grid_data, colWidths=[160, 340])
        summary_table.setStyle(TableStyle([
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('BOTTOMPADDING', (0,0), (-1,-1), 8),
            ('TOPPADDING', (0,0), (-1,-1), 8),
            ('LINEBELOW', (0,0), (-1,-1), 0.5, colors.HexColor("#cbd5e1")),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f8fafc")),
        ]))
        
        story.append(summary_table)
        story.append(Spacer(1, 16))
        
        # Findings Section
        story.append(Paragraph("Analysis Findings & Breakdown", heading_style))
        # Strip or replace newlines to Paragraph compatible formats
        clean_findings = findings.replace("\n", "<br/>")
        story.append(Paragraph(clean_findings, body_style))
        story.append(Spacer(1, 16))
        
        # Mitigations Section
        story.append(Paragraph("Recommended Mitigation Plan", heading_style))
        for item in mitigations:
            story.append(Paragraph(f"• {item}", body_style))
            story.append(Spacer(1, 4))
            
        doc.build(story)
        return f"Report successfully generated at: {pdf_path}"
    except Exception as e:
        return f"Failed to generate safety report: {str(e)}"


if __name__ == "__main__":
    # Start the FastMCP stdio transport server
    mcp.run()
