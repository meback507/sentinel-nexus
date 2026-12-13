"""ThreatGate Data Schemas & Contracts."""

from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class StrideCategory(str, Enum):
    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFO_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatItem(BaseModel):
    id: str
    stride_category: StrideCategory
    severity: Severity
    target_element: str
    is_mitigated: bool
    vulnerability_details: Optional[str] = None
    recommended_fix: Optional[str] = None


class ThreatModelReport(BaseModel):
    summary: str
    is_approved: bool
    threats: List[ThreatItem] = Field(default_factory=list)
    trust_boundaries_crossed: List[str] = Field(default_factory=list)
    dfd_mermaid: Optional[str] = None
    graph_nodes: Optional[List[dict]] = Field(default_factory=list)
    graph_edges: Optional[List[dict]] = Field(default_factory=list)


class ThreatDeltaReport(BaseModel):
    neutralized_threats: List[str] = Field(default_factory=list)
    new_unmitigated_threats: List[str] = Field(default_factory=list)
    is_pr_acceptable: bool
