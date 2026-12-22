"""FastAPI adapter for the public read API.

FastAPI and its dependencies live only in this isolated API package. The core
rb_service package has no third-party runtime imports. Bind this application
to loopback only and expose it through the outbound Cloudflare Tunnel.
"""

from __future__ import annotations

from fastapi import FastAPI, Request, Response

from . import db, service

app = FastAPI(
    title="RepoBeagle Read API",
    version="1",
    description=(
        "Read-only public catalog API. Serves bounded search, repository lookup, "
        "exact commit and history views, public pipeline and health. Never serves "
        "raw reports, queue rows, leases, signer material or private control routes."
    ),
    openapi_url="/openapi.json",
    docs_url=None,
    redoc_url=None,
)


def _dispatch(request: Request) -> Response:
    path = request.url.path
    if path in {"/healthz", "/livez"}:
        result = service.handle(
            None, request.method, path, request.url.query, dict(request.headers)
        )
        return _to_response(result)
    try:
        conn = db.connect()
    except Exception:
        result = service.error_response(503, "not_ready", "catalog unavailable")
        return _to_response(result)
    try:
        result = service.handle(
            conn,
            request.method,
            path,
            request.url.query,
            {key.lower(): value for key, value in request.headers.items()},
        )
    finally:
        conn.close()
    return _to_response(result)


def _to_response(result: service.Response) -> Response:
    return Response(
        content=result.body,
        status_code=result.status,
        headers=dict(result.headers),
    )


@app.get(
    "/healthz",
    tags=["health"],
    summary="Process liveness",
    responses={200: {"description": "Process is alive"}},
)
async def healthz(request: Request) -> Response:
    return _dispatch(request)


@app.get(
    "/livez",
    tags=["health"],
    summary="Process liveness alias",
    responses={200: {"description": "Process is alive"}},
)
async def livez(request: Request) -> Response:
    return _dispatch(request)


@app.get(
    "/readyz",
    tags=["health"],
    summary="Catalog readiness",
    responses={
        200: {"description": "Active catalog generation is readable"},
        503: {"description": "Catalog is not ready"},
    },
)
async def readyz(request: Request) -> Response:
    return _dispatch(request)


@app.get(
    "/v1/manifest.json",
    tags=["catalog"],
    summary="Versioned public catalog manifest",
)
async def manifest(request: Request) -> Response:
    return _dispatch(request)


@app.get(
    "/v1/index.json",
    tags=["catalog"],
    summary="Bounded catalog index",
    description="Bounded public catalog listing; use limit/offset pagination.",
)
async def index(
    request: Request,
    provider: str = "",
    host: str = "",
    risk: str = "",
    status: str = "",
    outcome: str = "",
    coverage: str = "",
    sort: str = "repo",
    limit: int = service.DEFAULT_INDEX_LIMIT,
    offset: int = 0,
) -> Response:
    return _dispatch(request)


@app.get(
    "/v1/search",
    tags=["catalog"],
    summary="Bounded catalog search",
    description=(
        "Bounded prefix search over public repositories with provider, risk, "
        "outcome, status and coverage filters. Requires q or a filter."
    ),
)
async def search(
    request: Request,
    q: str = "",
    provider: str = "",
    host: str = "",
    risk: str = "",
    status: str = "",
    outcome: str = "",
    coverage: str = "",
    sort: str = "repo",
    limit: int = service.DEFAULT_SEARCH_LIMIT,
    offset: int = 0,
) -> Response:
    return _dispatch(request)


@app.get(
    "/v1/pipeline.json",
    tags=["catalog"],
    summary="Bounded public pipeline snapshot",
    description="Public operational snapshot; excludes leases, failures and private repositories.",
)
async def pipeline(
    request: Request,
    limit: int = service.DEFAULT_PIPELINE_LIMIT,
) -> Response:
    return _dispatch(request)


@app.get(
    "/v1/repos/{host}/{owner}/{name}/latest.json",
    tags=["repositories"],
    summary="Repository read model",
    description=(
        "Status precedence: withdrawn/unavailable/never_resolved/pending/stale/verified_current."
    ),
)
async def latest(host: str, owner: str, name: str, request: Request) -> Response:
    return _dispatch(request)


@app.get(
    "/v1/repos/{host}/{owner}/{name}/commits/{sha}",
    tags=["repositories"],
    summary="Exact commit evidence",
    description="Public assessment metadata and allowlisted public findings for one revision.",
)
async def commit(host: str, owner: str, name: str, sha: str, request: Request) -> Response:
    return _dispatch(request)


@app.get(
    "/v1/repos/{host}/{owner}/{name}/history/index.json",
    tags=["repositories"],
    summary="Paginated repository history",
    description="Bounded history pagination over verified public derivatives.",
)
async def history(
    host: str,
    owner: str,
    name: str,
    request: Request,
    page: int = 1,
    limit: int = service.DEFAULT_HISTORY_LIMIT,
) -> Response:
    return _dispatch(request)


@app.api_route(
    "/{path:path}",
    methods=["GET", "HEAD"],
    include_in_schema=False,
)
async def not_found(path: str, request: Request) -> Response:
    return _dispatch(request)
