# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The application factory: settings, pool, logging, the error envelope, the routes.

Run under uvicorn bound to 127.0.0.1 only (a web server in front handles the outside):
    OAP_ENV_FILE=/etc/oap/oap.env uvicorn oap.main:app --host 127.0.0.1 --port 8710 --workers 2
Behind a front on another address (a Swarm stack), run uvicorn with --no-proxy-headers and name the front in
OAP_TRUSTED_PROXIES (oap/proxies.py): never --forwarded-allow-ips "*" (D.3996).
"""
import contextlib
import hmac
import os
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__, apidocs, bodycap, connections, db, errors, logs, outbound, pagepolicy, proxies, ratelimit, settings as settings_mod, timefmt
from .api import old_names
from .audit import reads as audited_reads
from .audit import refused as refused_tries
from .auth import apikeys, sessions
from .db import migrate
from .records import extra_fields

# oap-vocabulary: begin compatibility-api - the Compatibility API's endpoint list, answered by the Compatibility API's /info (Charter Article 8)
API_ENDPOINTS = ("apikeys, batch, compounds, config, event, events, experiments, experiments_templates, exports, "
                 "extra_fields_keys, favtags, idps, idps_sources, import, info, instance, items, items_types, oap, "
                 "reports, storage_units, team_tags, teams, todolist, unfinished_steps, users")
# oap-vocabulary: end
LOCAL = {"127.0.0.1", "::1", "localhost", "testclient"}
# D.3996: headers a proxy uses to name another address. A request carrying any of them came through a proxy (or claims
# to), so it is never "on this machine", whatever address the header names or the server rewrote the client to.
FORWARDING_HEADERS = ("x-forwarded-for", "forwarded", "x-real-ip", "x-forwarded-host", "via")


def socket_peer(request):
    """The address of the connection's real socket peer, never one a header named. uvicorn's proxy-header handling
    rewrites the client only when X-Forwarded-For is present, so with no forwarding header at all the client is the
    socket peer; with any forwarding header there is no socket peer to trust here and the answer is None."""
    headers = request.headers
    if any(name in headers for name in FORWARDING_HEADERS):
        return None
    if "oap.peer" in request.scope:           # kept by oap/proxies.py before any forwarded address is applied
        return request.scope["oap.peer"]
    return request.client.host if request.client else None


def is_local(request):
    """Only a caller on this machine's loopback that came through no proxy (D.3996)."""
    return socket_peer(request) in LOCAL


def metrics_token_ok(request, path):
    """Authorization: Bearer <token> matching the file OAP_METRICS_TOKEN_FILE names, compared in constant time. No file
    named: the token way in does not exist. A file that is empty or cannot be read refuses every token."""
    if not path:
        return False
    auth = request.headers.get("authorization") or ""
    scheme, _, given = auth.partition(" ")
    if scheme.lower() != "bearer" or not given.strip():
        return False
    try:
        with open(path, encoding="utf-8") as fh:
            want = fh.read().strip()
    except (OSError, UnicodeDecodeError):
        return False
    if not want:
        return False
    return hmac.compare_digest(given.strip().encode("utf-8"), want.encode("utf-8"))


def create_app(cfg=None):
    cfg = cfg or settings_mod.load()
    timefmt.set_zone(cfg.timezone)
    outbound.configure(cfg.outbound_allow)
    connections.configure(cfg)          # #103 R110: what an outside connection must be on a release installation
    log = logs.setup(cfg.log_level)
    @contextlib.asynccontextmanager
    async def lifespan(started):
        from .people import handover      # #103 R93 (5): a release installation with no good setup record doesn't start
        handover.start_check(cfg)
        if handover.is_release(cfg):
            from .db import audit_account       # #103 R103: the platform's account can't turn the audit protections off
            audit_account.start_check(app.state.pool, cfg)
            from . import writelock         # #111 R72 (1): the first start waits for the first write-lock credential
            writelock.first_credential_check(app.state.pool, cfg)
            handover.later_start_check(app.state.pool, cfg)       # #103 R93 (6): a built-in value is refused at every start
        hook = getattr(started.state, "at_start", None)
        if hook is not None:
            hook()
        yield

    app = FastAPI(lifespan=lifespan, title="LabLynx OAP", version=__version__, root_path=cfg.root_path or "",
                  openapi_url="/api/v2/openapi.json", docs_url=None, redoc_url=None,
                  description="LabLynx Open Application Platform, LabLynx OAP (AGPL-3.0-only). Serves the Compatibility API, LabLynx's own, "
                              "and adds to it under /api/v2/oap/.")
    app.state.settings = cfg
    app.state.pool = db.Pool(cfg.db_params(), size=cfg.pool_size)
    _pepper_cache = {}

    def pepper():
        if "v" not in _pepper_cache:
            _pepper_cache["v"] = apikeys.read_pepper(cfg.api_key_pepper_file)
        return _pepper_cache["v"]
    app.state.pepper = pepper
    app.state.metrics = {"requests": 0, "errors_5xx": 0}
    app.state.limiter = ratelimit.Limiter(cfg.rate_burst, cfg.rate_sustained, cfg.rate_downloads,
                                          site_burst=cfg.rate_site_burst, site_sustained=cfg.rate_site_sustained)
    app.state.extra_fields = extra_fields.Answers()
    app.state.today = old_names.today_utc        # the clock old_names reads; a test replaces it

    def counted(request, spend=True):
        return app.state.limiter.check(ratelimit.caller_id(request, sessions.cookie_name(cfg)), download=ratelimit.is_download(request), spend=spend)

    def too_many(wait):
        return JSONResponse({"code": 429, "message": ratelimit.REFUSED, "description": "retry after %d s" % wait}, status_code=429,
                            headers={"Retry-After": str(wait)})

    @app.middleware("http")
    async def request_log(request: Request, call_next):
        rid = request.headers.get("x-request-id") or ""
        try:
            rid = str(uuid.UUID(rid))
        except ValueError:
            rid = str(uuid.uuid4())
        request.state.request_id = rid
        request.state.user_id = None
        request.state.team = None
        request.state.rate_counted = False
        request.state.read_row = None
        t0 = time.monotonic()
        status = 500
        scope = contextlib.ExitStack()
        scope.enter_context(app.state.pool.request())      # #103 R118: this request's transactions share one connection
        try:
            try:
                from .people import standing      # #103 R113 (4): a request makes the warnings that are due before it is answered
                if standing.sweep_due(app.state.pool):
                    await run_in_threadpool(standing.maybe_warn, app.state.pool)
                limited = not request.url.path.endswith(ratelimit.EXEMPT_PATHS)
                names_someone = ratelimit.names_someone(request)
                who = ratelimit.caller_id(request, sessions.cookie_name(cfg)) if limited else None
                credential = bool(who) and who[:2] in ("k:", "s:")
                wait = app.state.limiter.failing(who, ratelimit.client_host(request)) if credential else None
                if wait is None:
                    wait = counted(request, spend=not names_someone) if limited else None
                if wait is not None:
                    response = too_many(wait)
                elif old_names.is_old_route(request.scope):
                    response = old_names.answer(request)     # the former routes: a redirect for 90 days, then 404
                else:
                    response = await call_next(request)
                    if request.state.read_row is not None and response.status_code < 300:
                        response = await audited_reads.recorded(request, response)
                    # #103 R108: a refused try is saved before its refusal is sent, apart from the audit log
                    await run_in_threadpool(refused_tries.after, request, response, app.state.pool, cfg)
                if limited and names_someone and wait is None and not request.state.rate_counted:
                    counted(request)                         # refused or not a route's: the credential's own allowance
                if credential and wait is None:              # a refused credential counts against the address (F-004)
                    if response.status_code == 401:
                        app.state.limiter.failed(ratelimit.client_host(request), who)
                    elif response.status_code < 400:
                        app.state.limiter.worked(who)
            except Exception as exc:  # noqa: BLE001 - answered here, so the connection stays usable
                log.error("unhandled", exc_info=exc, extra={"oap": {"request_id": rid, "event": "unhandled error"}})
                if errors.is_full(exc):                     # D.2771: the disk refused it for space
                    response = JSONResponse(errors.full_answer(rid), status_code=507)
                else:
                    response = JSONResponse({"code": 500, "message": "Something went wrong on the server.",
                                             "description": "request id %s" % rid}, status_code=500)
            status = response.status_code
        finally:
            scope.close()
            route = request.scope.get("route")
            app.state.metrics["requests"] += 1
            if status >= 500:
                app.state.metrics["errors_5xx"] += 1
            logs.request_line(request_id=rid, method=request.method,
                              route=getattr(route, "path", None) or "(no route)", status=status,
                              duration_ms=int((time.monotonic() - t0) * 1000),
                              user_id=request.state.user_id, team=request.state.team)
        response.headers["X-Request-Id"] = rid
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"      # a page elsewhere cannot load any answer
        response.headers["X-Content-Type-Options"] = "nosniff"     # ASVS V3.4.4: a browser never guesses an answer's type
        if "content-security-policy" not in response.headers:
            response.headers["Content-Security-Policy"] = pagepolicy.DEFAULT_POLICY     # #103 R101: no answer is framed or loads anything
        if "cache-control" not in response.headers and "/api/" in request.url.path:
            # laboratory data is not kept by a shared workstation's browser or a proxy after sign-out
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(errors.OAPError)
    async def oap_error(request: Request, exc: errors.OAPError):
        request.state.refusal_message = exc.message
        return JSONResponse(exc.body(), status_code=exc.status, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        where = ""
        for e in exc.errors():
            loc = [str(x) for x in e.get("loc", ()) if x not in ("body", "path", "query")]
            if loc:
                where = loc[-1]
                break
        msg = ("Incorrect value for %s" % where) if where else "The request is not valid"
        return JSONResponse({"code": 400, "message": msg, "description": ""}, status_code=400)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404 and "/api/v2" in request.url.path:
            # As the Compatibility API does on 2.x: an unknown endpoint answers 400 listing the endpoints.
            return JSONResponse({"code": 400, "message": "Invalid endpoint: available endpoints: " + API_ENDPOINTS,
                                 "description": ""}, status_code=400)
        return JSONResponse({"code": exc.status_code, "message": str(exc.detail), "description": ""},
                            status_code=exc.status_code)

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception):
        log.error("unhandled", exc_info=exc, extra={"oap": {"request_id": getattr(request.state, "request_id", None),
                                                             "event": "unhandled error"}})
        if errors.is_full(exc):                             # D.2771: the disk refused it for space
            return JSONResponse(errors.full_answer(getattr(request.state, "request_id", "")), status_code=507)
        return JSONResponse({"code": 500, "message": "Something went wrong on the server.",
                             "description": "request id %s" % getattr(request.state, "request_id", "")},
                            status_code=500)

    # -- health: answered only from localhost, never from outside ---------------------------
    def _local(request):
        # The real socket peer only (D.3996): a forged X-Forwarded-For naming 127.0.0.1 is refused, not believed.
        if not is_local(request):
            raise errors.OAPError(404, "Not found")

    @app.get("/healthz", include_in_schema=False)
    def healthz(request: Request):
        _local(request)
        return {"ok": True}

    def readiness():
        """The four checks and whether all pass, with the secret-sealing key named beside them (not counted):
        /readyz and an administrator's GET /api/v2/oap/health
        answer from this one place. The reasons name a state or an error's type, never a path."""
        checks = {}
        try:
            with app.state.pool.tx(readonly=True) as tx:
                tx.val("SELECT 1")
            checks["database"] = "ok"
        except Exception as e:  # noqa: BLE001 - reported, not raised
            checks["database"] = "unreachable (%s)" % type(e).__name__
        try:
            st = migrate.status(cfg.db_params())
            checks["migrations"] = "ok (at %04d)" % st["current"] if st["at_head"] else \
                ("behind: at %04d, newest file %04d%s" % (st["current"], st["head"],
                                                          ("; " + st["problem"]) if st["problem"] else ""))
        except Exception as e:  # noqa: BLE001
            checks["migrations"] = "cannot read (%s)" % type(e).__name__
        try:
            os.makedirs(cfg.files_root, exist_ok=True)
            probe = os.path.join(cfg.files_root, ".readyz")
            with open(probe, "w") as fh:
                fh.write("ok")
            os.remove(probe)
            checks["file_store"] = "ok"
        except OSError as e:
            checks["file_store"] = ("full (no space left)" if errors.is_full(e)
                                    else "not writable (%s)" % type(e).__name__)
        try:
            p = pepper()
        except apikeys.PepperMissing:
            checks["api_key_pepper"] = "missing"
        else:
            try:
                checks["api_key_pepper"] = apikeys.pepper_state(app.state.pool, p)
            except Exception as e:  # noqa: BLE001 - the database line already says why
                checks["api_key_pepper"] = "cannot compare (%s)" % type(e).__name__
        ready = all(str(v).startswith("ok") for v in checks.values())
        # The secret-sealing key is named, but does not count against readiness. Only mail and
        # timestamps need it; sign-in, records and API keys do not, so an update is not rolled back over it.
        try:
            from .people import config as config_mod
            with app.state.pool.tx(readonly=True) as tx:
                checks["secret_sealing_key"] = config_mod.sealing_check(tx, cfg)
        except Exception as e:  # noqa: BLE001 - reported, not raised
            checks["secret_sealing_key"] = "cannot read (%s)" % type(e).__name__
        return ready, checks

    app.state.readiness = readiness

    def set_up_at_start():
        """A new client server sets up its first administrator, the Host's key and its sign-in provider (oap/start.py).
        Each step does nothing once it is done, and one that fails waits for the next start. Every start also records
        the pepper's check value if none is kept yet, and compares it (apikeys.pepper_state): a replaced pepper is
        logged here and named on every health answer."""
        try:
            state = apikeys.pepper_state(app.state.pool, pepper())
            if state != "ok":
                log.warning("api key pepper %s", state)
        except Exception:  # noqa: BLE001 - a missing pepper or an unready database is the health answer's to name
            pass
        try:
            from .people import standing      # #103 R113 (3): a changed installation time zone is written to the audit log
            standing.note_zone(app.state.pool, timefmt.zone().key)
        except Exception as exc:  # noqa: BLE001 - an unready database is the health answer's to name; the next start writes it
            log.warning("time zone change not noted: %s", type(exc).__name__)
        if cfg.first_admin_email or cfg.host_key or cfg.idp_metadata_url:
            from . import start
            from .db import wait
            wait.wait_for_db(cfg.db_params(), timeout=cfg.db_wait_seconds)
            start.run(cfg, app.state.pool, pepper)
    app.state.at_start = set_up_at_start

    @app.get("/readyz", include_in_schema=False)
    def readyz(request: Request):
        _local(request)
        ok, checks = readiness()
        return JSONResponse({"ok": ok, "checks": checks}, status_code=200 if ok else 503)

    @app.get("/metrics", include_in_schema=False)
    def metrics(request: Request):
        # On this machine's loopback, or with the monitoring token from OAP_METRICS_TOKEN_FILE (a monitor elsewhere on the
        # stack's network). Without that setting, only the loopback, as before.
        if not metrics_token_ok(request, cfg.metrics_token_file):
            _local(request)
        m = app.state.metrics
        text = ("# TYPE oap_requests_total counter\noap_requests_total %d\n"
                "# TYPE oap_errors_5xx_total counter\noap_errors_5xx_total %d\n"
                "# TYPE oap_rate_limited_total counter\noap_rate_limited_total %d\n"
                % (m["requests"], m["errors_5xx"], app.state.limiter.refused))
        from .db import lockwait
        text += refused_tries.alarm_text()             # #103 R108: tries that could not be saved
        text += ("# TYPE oap_db_reconnects_total counter\noap_db_reconnects_total %d\n" % app.state.pool.reconnects)   # R118
        text += lockwait.WAITS.text()                  # #103 R107 (7): how long transactions wait for the chain's lock
        site = app.state.limiter.site_key_refusals()   # #103 R121: a site-scope key's refusals by its number
        if site:
            text += "# TYPE oap_rate_limited_site_key_total counter\n" + "".join(
                'oap_rate_limited_site_key_total{key="%d"} %d\n' % (k, n) for k, n in site)
        by = app.state.limiter.refusals()           # refusals per caller, by a short hash, never the key
        if by:
            text += "# TYPE oap_rate_limited_by_caller_total counter\n" + "".join(
                'oap_rate_limited_by_caller_total{caller="%s"} %d\n' % (c, n) for c, n in by)
        try:
            # The worker: jobs by state (a dead job is one that failed five times), the last blob check's
            # mismatches.
            from .worker import jobs as jobs_mod
            with app.state.pool.tx(readonly=True) as tx:
                states = jobs_mod.counts(tx)
                bad_blobs = tx.val("SELECT COALESCE((payload->'result'->>'mismatches')::int, 0) FROM oap.jobs "
                                   "WHERE kind = 'blob-verify' AND state = 'done' ORDER BY finished_at DESC LIMIT 1")
            text += "# TYPE oap_jobs gauge\n" + "".join(
                'oap_jobs{state="%s"} %d\n' % (s, n) for s, n in sorted(states.items()))
            text += "# TYPE oap_jobs_dead gauge\noap_jobs_dead %d\n" % states.get("dead", 0)
            text += "# TYPE oap_blob_mismatches gauge\noap_blob_mismatches %d\n" % int(bad_blobs or 0)
            # No chain-only line: a checkpoint's verified_ok covers only the database checks, and no metric may show
            # that as the whole result (#103 R89 (6)). oap_audit_whole_chain_result is the whole one.
            from .audit import copier
            with app.state.pool.tx(readonly=True) as tx:
                text += copier.metrics_text(tx)          # the outside copy (#103 R88 (6))
                text += refused_tries.metrics_text(tx)   # refused tries kept (#103 R108)
        except Exception as e:  # noqa: BLE001 - the counters above still answer
            text += "# oap_jobs unavailable: %s\n" % type(e).__name__
        return PlainTextResponse(text)

    from .api import lab_public, sitelinks, sso, teamname
    from .api.platform import additions, applications, ops, store, write_lock
    from .api.platform import apidocs as api_reference_page
    from .api.platform import identifiers   # lxnum-123: Entry Numbering's record identifiers (held from a Platform release)
    from .api.v2 import appstore, events, files, grants, invitations, labs, labportal, people, records, site_admin, teams, welcome
    app.include_router(sso.router)
    app.include_router(sitelinks.router)     # #152 R20: Sign up, Sign in, Contact sales
    app.include_router(teamname.router)      # #152 T6b: the new team's name right after sign-up
    app.include_router(additions.router)
    app.include_router(identifiers.router)   # lxnum-123
    app.include_router(ops.router)
    app.include_router(applications.router)
    app.include_router(store.router)
    app.include_router(invitations.router)   # #152 R4
    app.include_router(appstore.router)      # 3.0.3 shared app storage (D.5805)
    app.include_router(labs.router)          # #157 R8: labs, owned by the account owner
    app.include_router(labportal.router)     # #157 step 3: LabPortal, a lab's clients and staff
    app.include_router(welcome.router)       # #157 step 4: the owner's Welcome page, its editor and files
    app.include_router(lab_public.router)    # #157 step 4: a lab's public Welcome page (no sign-in; every refusal is one answer)
    app.include_router(teams.router)
    app.include_router(people.router)
    app.include_router(events.router)
    app.include_router(site_admin.router)
    app.include_router(grants.router)
    app.include_router(write_lock.router)
    app.include_router(api_reference_page.router)      # X-160 to X-162: the signed-in API reference
    apidocs.install(app)                               # the OpenAPI description says what each route means
    app.include_router(files.router)
    app.include_router(records.router)

    def upload_limit():
        from .files import uploads as U
        with app.state.pool.tx(readonly=True) as tx:
            return U.max_bytes(tx)
    app.add_middleware(bodycap.BodyCap, limit=upload_limit)      # a form body capped before it is spooled
    # D.3996: outermost, so it sees the socket peer first; a forwarded address only from OAP_TRUSTED_PROXIES.
    app.add_middleware(proxies.TrustedProxies, trusted=proxies.Trusted(cfg.trusted_proxies))

    return app


def _lazy():
    """`oap.main:app` for uvicorn: built on first import with the settings from the environment."""
    built = create_app()
    built.state.extra_fields.warm_in_background(built.state.pool)
    return built


app = None
if os.environ.get("OAP_NO_AUTOAPP") != "1":
    try:
        app = _lazy()
    except Exception as _exc:  # noqa: BLE001 - importing for tests or tooling without a configured server
        app = None
        from .settings import ReleaseRefused
        if isinstance(_exc, ReleaseRefused):
            raise      # #103 R98, R99: a release installation whose settings are refused does not start, and never serves errors
