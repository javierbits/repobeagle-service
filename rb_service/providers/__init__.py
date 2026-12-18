"""Provider adapters for bounded discovery and revision-pinned manifests."""

from .base import (
    Budget,
    ChangePage,
    ChangeRecord,
    HeadResult,
    HttpTransport,
    ManifestEntry,
    ManifestResult,
    ProviderAdapter,
    ProviderError,
    RepoRef,
    as_ref,
)
from .github import GitHubAdapter
from .huggingface import HuggingFaceAdapter
from .modelscope import ModelScopeAdapter

ADAPTERS = {
    "huggingface": HuggingFaceAdapter,
    "github": GitHubAdapter,
    "modelscope": ModelScopeAdapter,
}


def adapter_for(ref: RepoRef, transport: HttpTransport | None = None) -> ProviderAdapter:
    cls = ADAPTERS.get(ref.provider)
    if cls is None:
        raise ValueError("no adapter for provider")
    adapter = cls(transport=transport)
    if ref.host not in adapter.hosts:
        raise ValueError("no adapter for provider host")
    return adapter


__all__ = [
    "ADAPTERS",
    "Budget",
    "ChangePage",
    "ChangeRecord",
    "GitHubAdapter",
    "HeadResult",
    "HttpTransport",
    "HuggingFaceAdapter",
    "ManifestEntry",
    "ManifestResult",
    "ModelScopeAdapter",
    "ProviderAdapter",
    "ProviderError",
    "RepoRef",
    "adapter_for",
    "as_ref",
]
