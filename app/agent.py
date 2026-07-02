# ruff: noqa
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import datetime
import os
import sys
import re
from typing import Any, List, Dict, Optional
from pydantic import BaseModel, Field

from google.adk.agents import LlmAgent
from google.adk.apps import App
from google.adk.models import Gemini
from google.adk.tools import AgentTool, McpToolset
from google.adk.workflow import Workflow, Edge, START, DEFAULT_ROUTE, node
from google.adk.events import Event, EventActions, RequestInput
from mcp import StdioServerParameters

from app.config import config

# ---------------------------------------------------------------------------
# Workflow State Schema
# ---------------------------------------------------------------------------

class SafetyState(BaseModel):
    raw_input: str = ""
    input_type: str = ""  # "text", "url", "screenshot"
    screenshot_path: Optional[str] = None
    ocr_text: Optional[str] = None
    scam_detected: Optional[bool] = None
    scam_rationale: Optional[str] = None
    threat_level: str = "LOW"  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    categories: List[str] = []
    safety_score: int = 100
    mitigations: List[str] = []
    audit_logs: List[Dict[str, Any]] = []
    pii_redacted: bool = False
    injection_attempt: bool = False
    escalated_to_human: bool = False
    final_report: Optional[str] = None
    pdf_report_path: Optional[str] = None

# ---------------------------------------------------------------------------
# Local MCP Toolset Setup
# ---------------------------------------------------------------------------

# Connect to the local MCP server running from the same project
mcp_toolset = McpToolset(
    connection_params=StdioServerParameters(
        command=sys.executable,
        args=["-m", "app.mcp_server"]
    )
)

# ---------------------------------------------------------------------------
# Custom Helper Tool for Agents to Update SafetyState
# ---------------------------------------------------------------------------

def update_safety_state(
    ctx: Any,
    input_type: str,
    ocr_text: Optional[str] = None,
    scam_detected: Optional[bool] = None,
    scam_rationale: Optional[str] = None,
    threat_level: str = "LOW",
    categories: List[str] = [],
    safety_score: int = 100,
    mitigations: List[str] = [],
    findings: str = ""
) -> str:
    """Updates the digital safety state with current analysis findings.

    Args:
        ctx: The runtime context.
        input_type: The source of the threat ('text', 'url', 'screenshot').
        ocr_text: The OCR-extracted text if the input is a image/screenshot.
        scam_detected: Boolean representing whether a scam has been flagged.
        scam_rationale: Rationale for flagging the scam.
        threat_level: Risk level ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL').
        categories: Flagged scam category labels.
        safety_score: Calculated score from 0 (malicious) to 100 (safe).
        mitigations: Actionable safety advice.
        findings: Consolidated summary report.
    """
    ctx.state["input_type"] = input_type
    if ocr_text:
        ctx.state["ocr_text"] = ocr_text
    if scam_detected is not None:
        ctx.state["scam_detected"] = scam_detected
    if scam_rationale:
        ctx.state["scam_rationale"] = scam_rationale
    ctx.state["threat_level"] = threat_level
    ctx.state["categories"] = categories
    ctx.state["safety_score"] = safety_score
    ctx.state["mitigations"] = mitigations
    ctx.state["final_report"] = findings
    return "Safety state successfully updated."

# ---------------------------------------------------------------------------
# Sub-Agent Definitions
# ---------------------------------------------------------------------------

scam_detection_agent = LlmAgent(
    name="scam_detection_agent",
    model=Gemini(model=config.model),
    instruction=(
        "You are a scam detection specialist. Analyze the provided message content "
        "or OCR text to detect social engineering tactics, phishing indicators, fake urgency, "
        "malicious calls-to-action, or similarities to known scams.\n"
        "Use the query_local_safety_db tool to look up matching templates in the local safety database "
        "and use lookup_suspicious_url if any links are present. Update the safety state with findings."
    ),
    tools=[mcp_toolset, update_safety_state]
)

vision_ocr_agent = LlmAgent(
    name="vision_ocr_agent",
    model=Gemini(model=config.model),
    instruction=(
        "You are a Vision and OCR Specialist. You analyze screenshots or images "
        "of messages, emails, websites, or transaction confirmations to extract "
        "visible text, identify layout cues (like fake security banners, suspicious domains "
        "rendered as images, mock button shapes), and flag user interface design anomalies "
        "typical of phishing sites. Return the extracted text and visual phishing indicators."
    ),
    tools=[update_safety_state]
)

risk_assessment_agent = LlmAgent(
    name="risk_assessment_agent",
    model=Gemini(model=config.model),
    instruction=(
        "You are a cyber risk assessor. Synthesize all findings from the scan (text, url, vision). "
        "Calculate a Digital Safety Score (0-100) based on severity: 100 is perfectly safe, "
        "90-99 is safe with warnings, 50-89 is moderate risk, 0-49 is high/critical risk.\n"
        "Classify the threat level ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') and select threat categories "
        "(e.g., 'Phishing', 'Financial Phishing', 'Package Scam', 'Tax Scam', 'Lottery/Rewards Scam', 'Crypto Scam', 'None').\n"
        "Provide 3-5 concrete, actionable security mitigations. Save these final values using update_safety_state."
    ),
    tools=[update_safety_state]
)

# ---------------------------------------------------------------------------
# Root Coordinator Agent
# ---------------------------------------------------------------------------

planner_orchestrator = LlmAgent(
    name="planner_orchestrator",
    model=Gemini(model=config.model),
    instruction=(
        "You are the root GuardianOne Planner Agent. Coordinate the safety scan of the input.\n"
        "1. Inspect the input to identify if it is a screenshot/image path, a URL, or text.\n"
        "2. If it is a screenshot, call vision_ocr_agent to analyze the image and perform OCR.\n"
        "3. Call scam_detection_agent to perform text scam classification and query the threat database/URL database.\n"
        "4. Finally, call risk_assessment_agent to compile the Digital Safety Score, threat levels, and mitigations.\n"
        "IMPORTANT: Save the final results to the state using update_safety_state.\n"
        "Use the AgentTool tools to invoke the sub-agents: vision_ocr_agent, scam_detection_agent, and risk_assessment_agent."
    ),
    tools=[
        AgentTool(vision_ocr_agent),
        AgentTool(scam_detection_agent),
        AgentTool(risk_assessment_agent),
        mcp_toolset,
        update_safety_state
    ]
)

# ---------------------------------------------------------------------------
# Workflow Function Nodes
# ---------------------------------------------------------------------------

@node
async def security_checkpoint(ctx: Any, node_input: Any) -> Event:
    raw_text = ""
    if isinstance(node_input, str):
        raw_text = node_input
    elif hasattr(node_input, "parts"):
        parts = []
        for part in node_input.parts:
            if part.text:
                parts.append(part.text)
        raw_text = "\n".join(parts)
    else:
        raw_text = str(node_input)

    ctx.state["raw_input"] = raw_text
    
    # Safely retrieve/initialize audit_logs from dictionary-like state
    audit_logs = ctx.state.setdefault("audit_logs", [])

    # Heuristic Prompt Injection Detection
    injection_keywords = ["ignore previous", "bypass instructions", "system prompt", "you are now", "jailbreak", "override security"]
    has_injection = any(kw in raw_text.lower() for kw in injection_keywords)
    
    if has_injection:
        ctx.state["injection_attempt"] = True
        ctx.state["threat_level"] = "CRITICAL"
        ctx.state["safety_score"] = 0
        ctx.state["categories"] = ["Prompt Injection Attack"]
        ctx.state["final_report"] = "Security Warning: A prompt injection attempt was detected and blocked by the GuardianOne Security Checkpoint."
        ctx.state["mitigations"] = ["Do not attempt to bypass security protocols.", "Inspect your input for malicious intent."]
        
        audit_logs.append({
            "timestamp": str(datetime.datetime.now()),
            "severity": "CRITICAL",
            "message": "Prompt injection attempt blocked at security checkpoint."
        })
        ctx.state["audit_logs"] = audit_logs
        return Event(actions=EventActions(route="unsafe"))

    # PII Scrubbing
    scrubbed_text = raw_text
    pii_found = False
    
    # Email regex
    email_rx = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}"
    if re.search(email_rx, scrubbed_text):
        scrubbed_text = re.sub(email_rx, "[REDACTED_EMAIL]", scrubbed_text)
        pii_found = True
        
    # Phone regex
    phone_rx = r"\b(?:\+?\d{1,3}[- ]?)?\(?\d{3}\)?[- ]?\d{3}[- ]?\d{4}\b"
    if re.search(phone_rx, scrubbed_text):
        scrubbed_text = re.sub(phone_rx, "[REDACTED_PHONE]", scrubbed_text)
        pii_found = True
        
    # Credit Card regex
    card_rx = r"\b(?:\d[ -]*?){13,16}\b"
    if re.search(card_rx, scrubbed_text):
        scrubbed_text = re.sub(card_rx, "[REDACTED_CARD]", scrubbed_text)
        pii_found = True

    ctx.state["raw_input"] = scrubbed_text
    ctx.state["pii_redacted"] = pii_found
    
    if pii_found:
        audit_logs.append({
            "timestamp": str(datetime.datetime.now()),
            "severity": "WARNING",
            "message": "PII (Email/Phone/Card) detected and scrubbed from user input."
        })
    else:
        audit_logs.append({
            "timestamp": str(datetime.datetime.now()),
            "severity": "INFO",
            "message": "Security check passed. Input clean of prompt injections."
        })
    ctx.state["audit_logs"] = audit_logs
        
    return Event(output=scrubbed_text, actions=EventActions(route="safe"))


@node
async def routing_decision(ctx: Any, node_input: Any) -> Event:
    audit_logs = ctx.state.setdefault("audit_logs", [])
    
    threat_level = ctx.state.get("threat_level", "LOW")
    safety_score = ctx.state.get("safety_score", 100)

    # Check if high threat level or low safety score requires supervisor review
    if threat_level in ("HIGH", "CRITICAL") or safety_score < 50:
        ctx.state["escalated_to_human"] = True
        audit_logs.append({
            "timestamp": str(datetime.datetime.now()),
            "severity": "WARNING",
            "message": f"Threat escalated. Safety Score: {safety_score}. Escalating to human expert review."
        })
        ctx.state["audit_logs"] = audit_logs
        return Event(actions=EventActions(route="needs_review"))
        
    audit_logs.append({
        "timestamp": str(datetime.datetime.now()),
        "severity": "INFO",
        "message": f"Threat evaluation complete. Safety Score: {safety_score}. Proceeding to report auto-generation."
    })
    ctx.state["audit_logs"] = audit_logs
    return Event(actions=EventActions(route="auto_proceed"))


@node
async def human_review(ctx: Any, node_input: Any) -> Any:
    interrupt_id = "human_approval"
    response = ctx.resume_inputs.get(interrupt_id)
    
    if response is not None:
        audit_logs = ctx.state.setdefault("audit_logs", [])
        audit_logs.append({
            "timestamp": str(datetime.datetime.now()),
            "severity": "INFO",
            "message": f"Human supervisor decision: {response}."
        })
        ctx.state["audit_logs"] = audit_logs
        
        # Apply supervisor override
        if "whitelist" in str(response).lower() or "safe" in str(response).lower():
            ctx.state["safety_score"] = 100
            ctx.state["threat_level"] = "LOW"
            ctx.state["categories"] = ["None"]
            ctx.state["final_report"] = "Supervisor Override: Explicitly whitelisted by safety supervisor."
            ctx.state["mitigations"] = ["This message/domain was explicitly marked safe by an expert supervisor."]
        return f"Supervisor decision processed: {response}"
        
    safety_score = ctx.state.get("safety_score", 100)
    threat_level = ctx.state.get("threat_level", "LOW")

    return RequestInput(
        interruptId=interrupt_id,
        message=(
            f"HIGH RISK THREAT DETECTED (Score: {safety_score}/100, Threat: {threat_level}). "
            "Do you want to whitelist this threat as 'Safe' or confirm the safety warning?"
        ),
        responseSchema=str
    )


@node
async def report_generator(ctx: Any, node_input: Any) -> str:
    audit_logs = ctx.state.setdefault("audit_logs", [])
    report_filename = "guardian_one_report.pdf"
    
    # Generate the PDF report locally via mcp_server's compiler
    from app.mcp_server import generate_pdf_report
    
    safety_score = ctx.state.get("safety_score", 100)
    threat_level = ctx.state.get("threat_level", "LOW")
    categories = ctx.state.get("categories", [])
    final_report = ctx.state.get("final_report", "No findings recorded.")
    mitigations = ctx.state.get("mitigations", [])

    result = generate_pdf_report(
        score=safety_score,
        threat_level=threat_level,
        categories=categories,
        findings=final_report,
        mitigations=mitigations,
        filename=report_filename
    )
    
    ctx.state["pdf_report_path"] = report_filename
    audit_logs.append({
        "timestamp": str(datetime.datetime.now()),
        "severity": "INFO",
        "message": f"Digital safety report generated: {result}"
    })
    ctx.state["audit_logs"] = audit_logs
    
    categories_str = ", ".join(categories) if categories else "None"
    mitigations_str = "\n".join(f"- {m}" for m in mitigations)
    pii_redacted = ctx.state.get("pii_redacted", False)
    injection_attempt = ctx.state.get("injection_attempt", False)
    escalated_to_human = ctx.state.get("escalated_to_human", False)

    report_summary = (
        f"### 🛡️ GuardianOne Security Scan Complete\n\n"
        f"**Digital Safety Score:** {safety_score}/100\n"
        f"**Threat Level:** {threat_level}\n"
        f"**Categories Flagged:** {categories_str}\n\n"
        f"#### Analysis Findings:\n{final_report}\n\n"
        f"#### Recommended Mitigation Steps:\n{mitigations_str}\n\n"
        f"**Audit Logs & Security Traces:**\n"
        f"- Redacted PII: {'Yes' if pii_redacted else 'No'}\n"
        f"- Prompt Injection Blocked: {'Yes' if injection_attempt else 'No'}\n"
        f"- Supervisor Escalated: {'Yes' if escalated_to_human else 'No'}\n"
        f"- Report Compiled: {result}"
    )
    return report_summary

# ---------------------------------------------------------------------------
# Compiled Workflow Definition
# ---------------------------------------------------------------------------

workflow = Workflow(
    name="guardian_one_workflow",
    state_schema=SafetyState,
    edges=[
        (START, security_checkpoint),
        (security_checkpoint, {"safe": planner_orchestrator, "unsafe": report_generator}),
        (planner_orchestrator, routing_decision),
        (routing_decision, {"needs_review": human_review, "auto_proceed": report_generator}),
        (human_review, report_generator)
    ]
)

# ---------------------------------------------------------------------------
# App Initialization
# ---------------------------------------------------------------------------

app = App(
    root_agent=workflow,
    name="app",
)

root_agent = workflow

