# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
Masterserver/app/main.py — application factory (network plan §43).

The relay has no database. The one durable store is the opt-in settlement
ledger (``Masterserver/settlement``), mounted at /api/currency/v1 only when
PARTICLE_SETTLEMENT_CONFIG_FILE names its configuration. No access log (run
uvicorn with --no-access-log; see Masterserver/README.md). docs/redoc/openapi
are disabled; the exact public surface is pinned by ``tests/test_no_logging.py``
so an accidental FastAPI route cannot silently expand it.
"""

import asyncio
import json
import time
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from .config import config as default_config
from .health import create_health_router
from .hub import Hub
from .metrics import Metrics, runtime_metrics_loop
from .node_mesh import NodeMesh
from .routes import create_ws_router
from .state_channels import StateChannelBroker, create_state_channel_router
from .state_channel_federation import StateChannelFederation
from .trust import NodeTrust
from .turn import TurnCredentialIssuer
from .v2 import AdmissionLimiter, create_turn_limiter, create_v2_router
from .v3 import create_v3_router
from .v3_atlas import V3AtlasStore

SETTLEMENT_PREFIX = "/api/currency/v1"


def _settlement_section(path: str) -> tuple[dict, Path]:
    """The settlement config file's object and the folder its relative paths resolve against."""
    file = Path(path)
    try:
        value = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("PARTICLE_SETTLEMENT_CONFIG_FILE must name a readable JSON file") from exc
    if not isinstance(value, dict) or value.get("enabled") is not True:
        raise ValueError("PARTICLE_SETTLEMENT_CONFIG_FILE must hold an enabled settlement object")
    return value, file.resolve().parent


async def _cleanup_loop(
    hub: Hub,
    config,
    atlas: V3AtlasStore | None = None,
    state_channels: StateChannelBroker | None = None,
    federation: StateChannelFederation | None = None,
) -> None:
    while True:
        await asyncio.sleep(config.cleanup_interval_seconds)
        hub.prune_routes()
        hub.prune_stale_sessions()
        hub.prune_dedupe()
        if atlas is not None:
            atlas.prune()
        if state_channels is not None:
            await state_channels.prune()
        if federation is not None:
            await federation.prune()


def create_app(config=None) -> FastAPI:
    cfg = config or default_config
    app_metrics = Metrics()
    hub = Hub(cfg, app_metrics)
    trust = NodeTrust(cfg)
    atlas = V3AtlasStore(cfg, app_metrics)
    node_mesh = NodeMesh(cfg, hub, trust, app_metrics, atlas)
    turn_issuer = TurnCredentialIssuer(cfg, metrics=app_metrics)
    turn_limiter = create_turn_limiter(cfg)
    state_channels = StateChannelBroker(cfg, app_metrics)
    federation = StateChannelFederation(node_mesh, state_channels)
    games = None
    if cfg.game_service_enabled:
        from .game_service import GameService
        games = GameService(node_mesh)
    section = _settlement_section(cfg.settlement_config_file) if cfg.settlement_config_file else None
    currency_enabled = section is not None or bool(cfg.quorum_config_file)
    if currency_enabled:
        from settlement.api import router as settlement_router, start_settlement, stop_settlement
    if cfg.quorum_config_file:
        from settlement.quorum_config import start_quorum, stop_quorum
    if cfg.registry_config_file:
        from .network_registry import NetworkRegistry, create_network_registry_router

    stream_relay = None
    if cfg.stream_relay_config_file:
        from streams.policy import load_policy
        from streams.relay import StreamRelay
        from streams.router import create_stream_router
        stream_relay = StreamRelay(load_policy(cfg.stream_relay_config_file), node_id=cfg.node_id, metrics=app_metrics)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        tasks = []
        _app.state.network_registry = None
        try:
            async with AsyncExitStack() as cleanup:
                cleanup.push_async_callback(turn_issuer.close)
                if section is not None:
                    await start_settlement(_app, {"settlement": section[0]}, section[1], cfg.settlement_key_file,
                                           persistent_writer=cfg.settlement_persistent_writer)
                    cleanup.push_async_callback(stop_settlement, _app)
                if cfg.quorum_config_file:
                    await start_quorum(_app, cfg.quorum_config_file)
                    cleanup.push_async_callback(stop_quorum, _app)
                if cfg.registry_config_file:
                    from settlement.finality import verify_quorum_report
                    _app.state.network_registry = await asyncio.to_thread(NetworkRegistry.from_config_file, cfg.registry_config_file,
                        quorum_verifier=lambda report, authority, ledger: verify_quorum_report(report, authority, ledger, time.time_ns() // 1000000))
                    cleanup.push_async_callback(asyncio.to_thread, _app.state.network_registry.close)
                if stream_relay is not None:
                    await stream_relay.start()
                    cleanup.push_async_callback(stream_relay.stop)
                cleanup.push_async_callback(node_mesh.stop)
                if games is not None:
                    await games.start(_app.state.network_registry)
                federation.start(_app.state.network_registry)
                cleanup.push_async_callback(federation.stop)
                try:
                    tasks.append(asyncio.create_task(_cleanup_loop(hub, cfg, atlas, state_channels, federation)))
                    tasks.append(asyncio.create_task(runtime_metrics_loop(app_metrics, cfg.runtime_metrics_interval_seconds)))
                    await node_mesh.start()
                    yield
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            _app.state.network_registry = None

    app = FastAPI(
        title="Particle Masterserver",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.hub = hub
    app.state.config = cfg
    app.state.metrics = app_metrics
    app.state.trust = trust
    app.state.node_mesh = node_mesh
    app.state.v3_atlas = atlas
    app.state.stream_relay = stream_relay
    app.state.turn_issuer = turn_issuer
    app.state.state_channels = state_channels
    app.state.state_channel_federation = federation
    app.state.game_service = games
    app.state.network_registry = None
    try:
        allowed_origins = json.loads(cfg.allowed_origins_json)
    except json.JSONDecodeError as exc:
        raise ValueError("PARTICLE_ALLOWED_ORIGINS_JSON must be valid JSON") from exc
    if not isinstance(allowed_origins, list) or not all(isinstance(origin, str) for origin in allowed_origins):
        raise ValueError("PARTICLE_ALLOWED_ORIGINS_JSON must be a JSON string list")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["content-type", "authorization", "x-particle-state-client", "last-event-id",
                       "x-particle-state-owner", "x-particle-state-publication"],
    )
    if stream_relay is not None:
        app.include_router(create_stream_router(stream_relay, cfg, trust))
    app.include_router(create_health_router(hub, cfg, app_metrics, trust, node_mesh, federation))
    app.include_router(create_ws_router(hub, cfg))
    app.include_router(create_v2_router(hub, cfg, trust, app_metrics, node_mesh, turn_issuer, turn_limiter, federation))
    app.include_router(create_v3_router(hub, cfg, trust, app_metrics, node_mesh, atlas, turn_issuer, turn_limiter, federation))
    app.include_router(create_state_channel_router(hub, cfg, trust, app_metrics, state_channels, federation=federation))
    if games is not None:
        app.include_router(games.router())
    if cfg.registry_config_file:
        app.include_router(create_network_registry_router())
    if currency_enabled:
        settlement_limiter = AdmissionLimiter(
            per_client_burst=cfg.settlement_rate_burst,
            per_client_refill=cfg.settlement_rate_per_second,
            global_burst=cfg.settlement_global_burst,
            global_refill=cfg.settlement_global_per_second,
        )

        async def settlement_budget(request: Request) -> None:
            if not settlement_limiter.allow(request.client.host if request.client else "unknown"):
                app_metrics.increment("settlement_rate_rejections")
                raise HTTPException(status_code=429, detail="settlement rate limit exceeded", headers={"Retry-After": "1"})

        app.include_router(settlement_router, prefix=SETTLEMENT_PREFIX, dependencies=[Depends(settlement_budget)])
        if cfg.quorum_config_file:
            from settlement.particle_runtime import create_particle_router
            app.include_router(create_particle_router(), dependencies=[Depends(settlement_budget)])
    return app


app = create_app()
