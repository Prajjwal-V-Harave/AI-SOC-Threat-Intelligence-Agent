from typing import Literal

from pydantic import BaseModel, Field


class IncidentAnalysis(BaseModel):
    """Validated structure for AI (or mock) incident analysis. The AI explains; it never sets severity."""

    summary: str = Field(max_length=800)
    what_happened: str = Field(max_length=2500)
    attack_assessment: str = Field(max_length=1500)
    confidence: Literal["Low", "Medium", "High"]
    key_evidence: list[str] = Field(max_length=12)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=10)
    false_positive_considerations: list[str] = Field(default_factory=list, max_length=8)
    recommended_actions: list[str] = Field(max_length=12)
