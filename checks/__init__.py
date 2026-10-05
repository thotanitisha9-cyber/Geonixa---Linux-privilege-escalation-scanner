from dataclasses import dataclass
from typing import Optional, Dict, Any


@dataclass
class Finding:
    finding_id: str
    category: str
    severity: str
    title: str
    description: str
    affected_resource: str
    recommendation: str
    evidence: Optional[str] = None

    VALID_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

    def __post_init__(self):
        self.severity = self.severity.upper()

        if self.severity not in self.VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity: {self.severity}. "
                f"Valid values: {', '.join(sorted(self.VALID_SEVERITIES))}"
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "affected_resource": self.affected_resource,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


class BaseCheck:
    category = "General"

    def run(self):
        raise NotImplementedError
