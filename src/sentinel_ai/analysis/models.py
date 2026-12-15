from pydantic import BaseModel, ConfigDict


class ScoreBreakdownItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule: str
    points_applied: int
    reason: str
