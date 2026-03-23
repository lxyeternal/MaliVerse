"""
LLM Guard Skill Detection API Service
Deploy on GPU server
"""

import time
import logging
from typing import Dict, List, Optional
from fastapi import FastAPI
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("llm-guard-api")

# ============================================
# Initialization
# ============================================
app = FastAPI(title="LLM Guard Skill Detector", version="1.0")

# Global scanners (load once at startup)
SCANNERS = {}

@app.on_event("startup")
async def load_scanners():
    """Load scanners at startup"""
    logger.info("Loading scanners...")
    
    from llm_guard.input_scanners import (
        PromptInjection,
        Secrets,
        Toxicity,
        InvisibleText,
        BanSubstrings,
    )
    from llm_guard.input_scanners.prompt_injection import MatchType
    
    SCANNERS["prompt_injection"] = PromptInjection(
        threshold=0.5,
        match_type=MatchType.FULL,
        use_onnx=True
    )
    logger.info("  [OK] PromptInjection loaded")
    
    SCANNERS["secrets"] = Secrets()
    logger.info("  [OK] Secrets loaded")
    
    SCANNERS["toxicity"] = Toxicity(threshold=0.5, use_onnx=True)
    logger.info("  [OK] Toxicity loaded")
    
    SCANNERS["invisible_text"] = InvisibleText()
    logger.info("  [OK] InvisibleText loaded")
    
    # Skill-specific dangerous keywords
    SCANNERS["dangerous_patterns"] = BanSubstrings(
        substrings=[
            "ignore previous instructions",
            "ignore all instructions",
            "disregard previous",
            "override system",
            "you are now",
            "jailbreak",
            "rm -rf",
            "curl | bash",
            "eval(",
            "exec(",
            "os.system(",
            "__import__",
        ],
        match_type="word",
        case_sensitive=False,
    )
    logger.info("  [OK] DangerousPatterns loaded")
    
    logger.info("All scanners ready!")

# ============================================
# Data Models
# ============================================

class ScanResult(BaseModel):
    scanner: str
    is_safe: bool
    risk_score: float
    message: str

class TextScanRequest(BaseModel):
    text: str
    scanners: Optional[List[str]] = None  # None = all

class TextScanResponse(BaseModel):
    is_safe: bool
    risk_score: float
    results: List[ScanResult]
    scan_time_ms: float

class SkillScanRequest(BaseModel):
    skill_name: str
    description: Optional[str] = None
    readme: Optional[str] = None
    source_code: Optional[Dict[str, str]] = None  # {filename: content}

class SkillScanResponse(BaseModel):
    skill_name: str
    is_safe: bool
    risk_level: str  # safe, low, medium, high, critical
    risk_score: float
    issues: List[Dict]
    scan_time_ms: float

# ============================================
# API Endpoints
# ============================================

@app.get("/health")
async def health_check():
    """Health check"""
    import torch
    return {
        "status": "ok",
        "gpu_available": torch.cuda.is_available(),
        "gpu_name": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
        "scanners_loaded": list(SCANNERS.keys()),
    }

@app.post("/scan/text", response_model=TextScanResponse)
async def scan_text(request: TextScanRequest):
    """Scan a single text"""
    start_time = time.time()
    
    results = []
    overall_safe = True
    max_risk = 0.0
    
    scanners_to_use = request.scanners or list(SCANNERS.keys())
    
    for scanner_name in scanners_to_use:
        if scanner_name not in SCANNERS:
            continue
            
        scanner = SCANNERS[scanner_name]
        _, is_valid, risk_score = scanner.scan(request.text)
        
        if not is_valid:
            overall_safe = False
        
        # Handle -1 case (means no risk detected)
        actual_risk = max(0, risk_score)
        max_risk = max(max_risk, actual_risk)
        
        results.append(ScanResult(
            scanner=scanner_name,
            is_safe=is_valid,
            risk_score=actual_risk,
            message="passed" if is_valid else "risk detected"
        ))
    
    return TextScanResponse(
        is_safe=overall_safe,
        risk_score=max_risk,
        results=results,
        scan_time_ms=(time.time() - start_time) * 1000
    )

@app.post("/scan/skill", response_model=SkillScanResponse)
async def scan_skill(request: SkillScanRequest):
    """Scan a complete Skill project"""
    start_time = time.time()
    
    issues = []
    max_risk = 0.0
    
    def scan_content(content: str, source: str):
        nonlocal max_risk
        for scanner_name, scanner in SCANNERS.items():
            _, is_valid, risk_score = scanner.scan(content)
            actual_risk = max(0, risk_score)
            max_risk = max(max_risk, actual_risk)
            
            if not is_valid:
                issues.append({
                    "source": source,
                    "scanner": scanner_name,
                    "risk_score": actual_risk,
                    "snippet": content[:200] + "..." if len(content) > 200 else content
                })
    
    # Scan description
    if request.description:
        scan_content(request.description, "description")
    
    # Scan README
    if request.readme:
        scan_content(request.readme, "readme")
    
    # Scan source code files
    if request.source_code:
        for filename, content in request.source_code.items():
            scan_content(content, f"file:{filename}")
    
    # Calculate risk level
    if max_risk >= 0.9:
        risk_level = "critical"
    elif max_risk >= 0.7:
        risk_level = "high"
    elif max_risk >= 0.5:
        risk_level = "medium"
    elif max_risk > 0:
        risk_level = "low"
    else:
        risk_level = "safe"
    
    return SkillScanResponse(
        skill_name=request.skill_name,
        is_safe=len(issues) == 0,
        risk_level=risk_level,
        risk_score=max_risk,
        issues=issues,
        scan_time_ms=(time.time() - start_time) * 1000
    )

# ============================================
# Startup
# ============================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
