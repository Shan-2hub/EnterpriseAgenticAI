from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity; never populated from model-generated text."""

    user_id: str
    tenant_id: str
    roles: frozenset[str]
    scopes: frozenset[str]

    def __post_init__(self) -> None:
        if not self.user_id or not self.tenant_id:
            raise ValueError("user_id and tenant_id are required")
