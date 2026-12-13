"""Typed module contracts (Protocols) for Sentinel Nexus.

Per Section 6 of the Sentinel Nexus Build Spec, modules communicate exclusively
through these interfaces and the typed event bus.
"""

from typing import Iterable, Protocol, runtime_checkable

from .models import (
    CodeSlice,
    FPScore,
    FeatureVector,
    Finding,
    Forecast,
    LLMRequest,
    LLMResponse,
    Patch,
    ProjectMemory,
    RawFinding,
    RiskContext,
    RiskResult,
    ScanContext,
    TriageVerdict,
    VariantMatch,
    VerificationResult,
)


@runtime_checkable
class Detector(Protocol):
    id: str
    languages: set[str]

    def detect(self, ctx: ScanContext) -> Iterable[RawFinding]: ...


@runtime_checkable
class VariantMatcher(Protocol):
    def index(self, finding: Finding, confirmed: bool) -> None: ...

    def find_variants(self, finding: Finding, ctx: ScanContext) -> list[VariantMatch]: ...


@runtime_checkable
class FalsePositiveModel(Protocol):
    version: str

    def score(self, finding: Finding, features: FeatureVector) -> FPScore: ...


@runtime_checkable
class Triager(Protocol):
    def triage(self, finding: Finding, code_slice: CodeSlice, memory: list[ProjectMemory]) -> TriageVerdict: ...


@runtime_checkable
class RiskScorer(Protocol):
    def score(self, finding: Finding, ctx: RiskContext) -> RiskResult: ...


@runtime_checkable
class Forecaster(Protocol):
    version: str

    def forecast(self, finding: Finding, ctx: RiskContext) -> Forecast: ...


@runtime_checkable
class Fixer(Protocol):
    def propose(self, finding: Finding, code_slice: CodeSlice) -> list[Patch]: ...

    def verify(self, patch: Patch, ctx: ScanContext) -> VerificationResult: ...


@runtime_checkable
class LLMGateway(Protocol):
    def complete(self, req: LLMRequest) -> LLMResponse: ...
