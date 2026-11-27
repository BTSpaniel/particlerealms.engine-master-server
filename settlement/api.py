# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Opt-in HTTP adapter; bounded bodies and blocking SQL run outside the event loop."""
import asyncio
import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .config import configured_settlement
from .contracts import MAX_BODY_BYTES, MAX_RECOVERY_BYTES, ROUTES, SettlementError, canonical_request, parse_json
from .service import SettlementService

logger = logging.getLogger(__name__)
router = APIRouter()


def _service(request):
    service = getattr(request.app.state, "settlement", None)
    if service is None:
        raise SettlementError("settlement-disabled", 503)
    return service


@router.get("/status")
async def status(request: Request):
    try:
        return await run_in_threadpool(_service(request).status)
    except SettlementError as error:
        return JSONResponse({"error": error.code}, status_code=error.status)


@router.get("/manifest")
async def manifest(request: Request):
    """The ledger's genesis manifest. Its hash is the ledger's id, so anyone can check that a receipt's key is this ledger's own."""
    try:
        from .entities import ledger_public_manifest
        return await run_in_threadpool(ledger_public_manifest, _service(request))
    except SettlementError as error:
        return JSONResponse({"error": error.code}, status_code=error.status)


@router.get("/supply")
async def supply(request: Request, epoch: int | None = None, version: int = 1):
    """Public signed money report; the signature lets anyone check it came from this network."""
    try:
        if epoch is not None and not 0 <= epoch <= 2**40:
            raise SettlementError("integer-invalid")
        return await run_in_threadpool(_service(request).public_supply_report, epoch, version)
    except SettlementError as error:
        return JSONResponse({"error": error.code}, status_code=error.status)


def _handler(action):
    async def endpoint(request: Request):
        service, envelope = None, None
        try:
            service = _service(request)
            raw = bytearray()
            limit = MAX_RECOVERY_BYTES if action == "wallet.operation" else MAX_BODY_BYTES
            async for chunk in request.stream():
                if len(raw) + len(chunk) > limit:
                    raise SettlementError("request-too-large", 413)
                raw.extend(chunk)
            envelope = parse_json(bytes(raw), max_bytes=limit)
            canonical_request(envelope)
            if getattr(service, "settlement_mode", "service") == "quorum":
                return await service.handle(envelope, action,
                    trusted_height=request.query_params.get("trustedHeight"),
                    trusted_hash=request.query_params.get("trustedHash"))
            return await run_in_threadpool(service.handle, envelope, action)
        except SettlementError as error:
            logger.info("Settlement HTTP request rejected action=%s code=%s", action, error.code)
            # Only the authenticated, durably recorded outcome can terminate a
            # wallet's pending payment. Invalid authentication and infrastructure
            # errors leave recovery pending and never produce signed denials.
            response = getattr(error, "authenticated_response", None)
            if isinstance(service, SettlementService) and response is not None:
                return JSONResponse(response, status_code=error.status)
            return JSONResponse({"error": error.code}, status_code=error.status)
        except Exception:
            logger.exception("Settlement HTTP operation failed action=%s", action)
            return JSONResponse({"error": "settlement-unavailable"}, status_code=503)
    endpoint.__name__ = action.replace(".", "_")
    return endpoint


for path, action in ROUTES.items():
    router.add_api_route(path, _handler(action), methods=["POST"])


async def _refund_loop(service):
    while True:
        try:
            await run_in_threadpool(service.refund_expired)
        except Exception:
            logger.exception("Settlement expiry sweep failed; next sweep will retry")
        await asyncio.sleep(5)


async def start_settlement(app, config, base_directory, key_file=None, *, persistent_writer=False):
    if type(persistent_writer) is not bool:
        raise ValueError("Settlement writer policy must be explicit")
    if getattr(app.state, "settlement_writer", None) is not None:
        raise RuntimeError("Settlement writer is already owned by this application")
    app.state.settlement = None
    app.state.settlement_task = None
    configured = configured_settlement(config, base_directory, key_file)
    if configured is None:
        logger.info("Settlement disabled by deployment configuration")
        return
    from .storage import LedgerStore
    writer = LedgerStore(configured.database_path, persistent_writer=True) if persistent_writer else None
    try:
        service = SettlementService(configured, store=writer) if writer is not None else SettlementService(configured)
        await service.initialize()
        await run_in_threadpool(service.refund_expired)
        app.state.settlement_task = asyncio.create_task(_refund_loop(service), name="currency-refund-sweep")
        app.state.settlement_writer = writer
        app.state.settlement = service
    except BaseException as original:
        if writer is not None:
            try:
                await run_in_threadpool(writer.close)
            except BaseException:
                app.state.settlement_writer = writer
                original.add_note("Settlement writer cleanup could not be confirmed")
        raise


async def stop_settlement(app):
    task = getattr(app.state, "settlement_task", None)
    app.state.settlement = None
    try:
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
    finally:
        writer = getattr(app.state, "settlement_writer", None)
        if writer is not None:
            await run_in_threadpool(writer.close)
            app.state.settlement_writer = None
