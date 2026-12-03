"""All-Gemini-4 Model Factory enforcing ADK 2.0 & ThinkingConfig invariants."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

ThinkingLevel = Literal["LOW", "MEDIUM", "HIGH", "XHIGH"]
FORBIDDEN_GEMINI4_PARAMS = frozenset({"temperature", "top_p", "top_k", "thinking_budget"})
GLOBAL_ONLY_GEMINI4_MODELS = frozenset({"gemini-4-hydrogen", "gemini-4-neon"})


@dataclass(frozen=True)
class ModelSpec:
    role: str
    model_id: str
    location: str
    thinking_level: ThinkingLevel
    use_enterprise: bool = True

    def to_genai_config(self) -> dict[str, Any]:
        return {
            "model": self.model_id,
            "location": self.location,
            "google_genai_use_enterprise": self.use_enterprise,
            "thinking_config": {"thinking_level": self.thinking_level},
        }


def resolve_gemini4_model(
    role: str,
    model_id: str,
    model_location: str,
    regional_fallback: str,
    ai_region: str,
    thinking_level: ThinkingLevel,
    extra_params: dict[str, Any] | None = None,
) -> ModelSpec:
    """Resolve parameterized Gemini 4 model spec with strict thinking & residency guards."""
    if extra_params:
        bad = FORBIDDEN_GEMINI4_PARAMS.intersection(extra_params.keys())
        if bad:
            raise ValueError(
                f"Forbidden Gemini 4 parameter(s) {sorted(bad)}: use ThinkingConfig(thinking_level=...) only"
            )

    effective_model = model_id
    effective_location = model_location
    if model_location != "global" and model_id in GLOBAL_ONLY_GEMINI4_MODELS:
        effective_model = regional_fallback
        effective_location = ai_region

    return ModelSpec(
        role=role,
        model_id=effective_model,
        location=effective_location,
        thinking_level=thinking_level,
        use_enterprise=True,
    )
