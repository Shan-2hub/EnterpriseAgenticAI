"""Optional assessment stretch: deterministic data-residency routing demonstration."""
from dataclasses import dataclass


@dataclass(frozen=True)
class ModelEndpoint:
    name: str
    region: str


EU_ENDPOINT = ModelEndpoint("eu-local-simulated", "EU")
GLOBAL_ENDPOINT = ModelEndpoint("global-local-simulated", "GLOBAL")


def route_endpoint(tenant_region: str) -> ModelEndpoint:
    return EU_ENDPOINT if tenant_region.upper() == "EU" else GLOBAL_ENDPOINT


def assert_resident(tenant_region: str, endpoint: ModelEndpoint) -> None:
    if tenant_region.upper() == "EU" and endpoint.region != "EU":
        raise PermissionError("EU tenant request cannot leave the EU region")
