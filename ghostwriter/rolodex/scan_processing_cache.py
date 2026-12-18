"""Atomic cache transactions for the Scan Processing store (CW-13).

``scan_processing.py`` keeps locks, admission reservations, generation pointers,
results, and the retention ledger in the Django cache. Releasing a lock, swapping a
pointer, or publishing a result is only safe when "check who owns it" and "change it"
happen as one step; two separate ``cache.get``/``cache.delete`` calls leave a window in
which the owner can change (expiry followed by re-acquisition, clear, remove).

:func:`transact` is the one primitive everything uses. It reads a fixed set of *guard*
keys, lets a ``plan`` callback decide what to write from that snapshot, and applies the
writes only if every guard key still holds exactly the value the plan saw.

Backends
--------

``django_redis.cache.RedisCache`` (production and local development)
    The apply step is a single Lua script on the raw Redis connection: it compares
    every guard key's stored bytes with the bytes that were read (or checks the key is
    still absent) and performs all ``SET``/``DEL`` commands, or none. Keys are built
    with the backend's own ``make_key`` (prefix and version respected) and values are
    encoded and decoded by the backend's own serializer/compressor, so they stay
    readable through the normal ``cache.get``. The comparison is on the raw stored
    bytes, so it does not depend on pickling being deterministic. A guard that changed
    between the read and the script makes the script refuse; the transaction is then
    retried from a fresh read a bounded number of times.

    Raw-connection errors are *not* covered by django-redis's ``IGNORE_EXCEPTIONS``
    option. They are caught here and reported as :attr:`Outcome.failed`; nothing is
    ever reported as applied unless the script said so. A single Redis server (or a
    primary with replicas) is assumed: the script touches several keys, which Redis
    Cluster only allows when they share a hash slot.

Every other backend (``LocMemCache`` in the test settings)
    The same read/plan/apply sequence runs through the public cache API while holding
    one process-wide re-entrant lock, and :func:`add` takes the same lock. That is
    fully atomic for ``LocMemCache``, whose data never leaves the process. For any
    other shared backend it only serializes callers inside one process and is *not* a
    cross-process guarantee; a warning is logged once if such a backend is in use.
    Scan Processing is supported on django-redis only.

    The writes of one plan are separate cache calls here: the sets, in the order the
    plan lists them, then the deletes. Callers list an accounting key (the retention
    ledger) before the data it accounts for, so a write that is interrupted part-way
    leaves data over-counted (which housekeeping reconciles), never stored
    unaccounted. This only matters to tests that interrupt a transaction on purpose;
    ``LocMemCache`` data does not outlive its process.

Expiry
------

Every key a plan sets gets the same ``ttl``. On Redis they are written by one script
execution and therefore expire at the same instant. ``scan_processing.py`` relies on
that to give a job's result, workbook, pointer, and workspace record one lifetime.
"""

from __future__ import annotations

# Standard Libraries
import logging
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

# Django Imports
from django.core.cache import DEFAULT_CACHE_ALIAS, caches

logger = logging.getLogger(__name__)

try:  # django-redis is a hard dependency in deployments, optional for isolated tests
    # 3rd Party Libraries
    from django_redis.cache import RedisCache as _DjangoRedisCache
except Exception:  # pragma: no cover - import guard only
    _DjangoRedisCache = None  # type: ignore[assignment]

# How often a transaction is retried when a guard key changed under it.
MAX_ATTEMPTS = 12

_MISSING = object()
_PROCESS_LOCK = threading.RLock()
_warned_backends: set = set()

# KEYS: guard keys, then keys to set, then keys to delete.
# ARGV: number of guards, number of sets, TTL in milliseconds, then per guard a
#       presence flag ("1"/"0") and the expected raw value, then one value per set key.
_APPLY_LUA = """
local guards = tonumber(ARGV[1])
local sets = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local arg = 4
for i = 1, guards do
    local current = redis.call('GET', KEYS[i])
    if ARGV[arg] == '0' then
        if current then return 0 end
    else
        if (not current) or current ~= ARGV[arg + 1] then return 0 end
    end
    arg = arg + 2
end
for i = 1, sets do
    redis.call('SET', KEYS[guards + i], ARGV[arg], 'PX', ttl)
    arg = arg + 1
end
for i = guards + sets + 1, #KEYS do
    redis.call('DEL', KEYS[i])
end
return 1
"""


@dataclass
class Plan:
    """What a transaction should write, decided from the guard snapshot."""

    sets: Mapping[str, Any] = field(default_factory=dict)
    deletes: Sequence[str] = ()


@dataclass
class Abort:
    """Returned by a plan that decides nothing must be written."""

    reason: str = "refused"


@dataclass
class Outcome:
    """Result of :func:`transact`.

    ``applied`` is true only when every write happened. ``failed`` means the backend
    could not complete the transaction (connection error, or contention that outlasted
    the retries): nothing may be assumed written *or* unwritten. Otherwise the plan
    refused and ``reason`` says why. ``values`` is the last guard snapshot read.
    """

    applied: bool = False
    failed: bool = False
    reason: str = ""
    values: Dict[str, Any] = field(default_factory=dict)


PlanFn = Callable[[Dict[str, Any]], Any]


def _backend():
    return caches[DEFAULT_CACHE_ALIAS]


def is_redis(backend=None) -> bool:
    backend = backend if backend is not None else _backend()
    return _DjangoRedisCache is not None and isinstance(backend, _DjangoRedisCache)


def backend_is_atomic() -> bool:
    """Whether transactions are atomic across processes on the configured cache."""
    backend = _backend()
    if is_redis(backend):
        return True
    return type(backend).__name__ in {"LocMemCache", "DummyCache"}


def _warn_if_unsupported(backend) -> None:
    name = f"{type(backend).__module__}.{type(backend).__name__}"
    if type(backend).__name__ in {"LocMemCache", "DummyCache"} or name in _warned_backends:
        return
    _warned_backends.add(name)
    logger.warning(
        "Scan Processing is using cache backend %s, for which lock and quota updates are "
        "only atomic inside one process. Use django-redis in any multi-process deployment.",
        name,
    )


def add(key: str, value: Any, ttl: int) -> bool:
    """Atomically create ``key`` unless it exists (``SET NX`` on Redis).

    Returns ``False`` when the key exists *or* the cache is unavailable, so callers
    that take locks and reservations with it fail closed.
    """
    backend = _backend()
    if is_redis(backend):
        try:
            return bool(backend.add(key, value, ttl))
        except Exception:  # connection errors when IGNORE_EXCEPTIONS is off
            logger.warning("Scan Processing cache add failed for a reservation", exc_info=True)
            return False
    with _PROCESS_LOCK:
        return bool(backend.add(key, value, ttl))


def transact(keys: Iterable[str], plan: PlanFn, ttl: int) -> Outcome:
    """Run ``plan`` on a snapshot of ``keys`` and apply its writes atomically.

    ``plan`` receives ``{key: value or None}`` and returns a :class:`Plan` or an
    :class:`Abort`. It may be called more than once (after a concurrent change) and
    must not have side effects. Every key in ``keys`` is a guard: the writes are
    applied only if none of them changed since the snapshot. ``ttl`` (seconds) applies
    to every key the plan sets.
    """
    guard_keys = list(dict.fromkeys(keys))
    backend = _backend()
    if is_redis(backend):
        return _transact_redis(backend, guard_keys, plan, ttl)
    _warn_if_unsupported(backend)
    return _transact_locked(backend, guard_keys, plan, ttl)


def _resolve(plan: PlanFn, values: Dict[str, Any]) -> Tuple[Optional[Plan], Outcome]:
    decision = plan(dict(values))
    if isinstance(decision, Plan):
        return decision, Outcome(values=values)
    reason = decision.reason if isinstance(decision, Abort) else "refused"
    return None, Outcome(reason=reason, values=values)


# ---------------------------------------------------------------------------
# Process-locked fallback (LocMemCache)
# ---------------------------------------------------------------------------


def _read_locked(backend, guard_keys: List[str]) -> Dict[str, Any]:
    values: Dict[str, Any] = {}
    for key in guard_keys:
        value = backend.get(key, _MISSING)
        values[key] = None if value is _MISSING else value
    return values


def _transact_locked(backend, guard_keys: List[str], plan: PlanFn, ttl: int) -> Outcome:
    with _PROCESS_LOCK:
        last = Outcome(failed=True, reason="contention")
        for _attempt in range(MAX_ATTEMPTS):
            values = _read_locked(backend, guard_keys)
            decision, outcome = _resolve(plan, values)
            if decision is None:
                return outcome
            # Nothing inside this process can change the guards while the lock is held.
            # A shared backend could still be changed by another process, so the
            # guards are read once more right before writing; a difference restarts
            # the transaction from the new state.
            if _read_locked(backend, guard_keys) != values:
                last = Outcome(failed=True, reason="contention", values=values)
                continue
            for key, value in decision.sets.items():
                backend.set(key, value, ttl)
            if decision.deletes:
                backend.delete_many(list(decision.deletes))
            outcome.applied = True
            return outcome
        return last


# ---------------------------------------------------------------------------
# django-redis
# ---------------------------------------------------------------------------


def _redis_read(connection, real_keys: List[str]) -> List[Optional[bytes]]:
    """Read the raw stored values of the guard keys (a seam the race tests hook)."""
    return list(connection.mget(real_keys)) if real_keys else []


def _transact_redis(backend, guard_keys: List[str], plan: PlanFn, ttl: int) -> Outcome:
    client = backend.client
    ttl_ms = max(int(ttl * 1000), 1)
    last = Outcome(failed=True, reason="contention")
    try:
        connection = client.get_client(write=True)
        script = connection.register_script(_APPLY_LUA)
        real_guards = [str(client.make_key(key)) for key in guard_keys]
        for attempt in range(MAX_ATTEMPTS):
            raws = _redis_read(connection, real_guards)
            values = {
                key: (None if raw is None else client.decode(raw))
                for key, raw in zip(guard_keys, raws)
            }
            decision, outcome = _resolve(plan, values)
            if decision is None:
                return outcome
            set_items = list(decision.sets.items())
            script_keys = (
                real_guards
                + [str(client.make_key(key)) for key, _value in set_items]
                + [str(client.make_key(key)) for key in decision.deletes]
            )
            args: List[Any] = [len(real_guards), len(set_items), ttl_ms]
            for raw in raws:
                args.extend(("0", "") if raw is None else ("1", raw))
            args.extend(client.encode(value) for _key, value in set_items)
            if int(script(keys=script_keys, args=args)) == 1:
                outcome.applied = True
                return outcome
            last = Outcome(failed=True, reason="contention", values=values)
            time.sleep(random.uniform(0, 0.005 * (attempt + 1)))
    except Exception as exc:
        # redis.RedisError, django_redis ConnectionInterrupted, OSError, or a value that
        # cannot be decoded. Fail closed: report nothing as applied.
        logger.warning("Scan Processing cache transaction failed: %s: %s", type(exc).__name__, exc)
        return Outcome(failed=True, reason="backend", values=last.values)
    return last


# Keys the server looks at per ``SCAN`` call. The server's own default of 10 would
# take a round trip for every ten keys in the database.
_SCAN_BATCH = 1000


def list_keys(pattern: str) -> Optional[List[str]]:
    """Return the cache keys matching the glob ``pattern``, or ``None`` if unknown.

    Used to find Scan Processing data that no index names any more: by housekeeping
    for the whole store, and by a clear or a remove for one workspace's own prefix.
    On django-redis this is an incremental ``SCAN`` (never ``KEYS``), with the
    backend's own prefix and version applied and stripped again. ``None`` means the
    keys could not be enumerated (backend error, or a backend without enumeration);
    callers must treat that as "nothing is known", never as "there are no keys".
    """
    backend = _backend()
    try:
        if is_redis(backend):
            return [str(key) for key in backend.iter_keys(pattern, itersize=_SCAN_BATCH)]
        if type(backend).__name__ == "LocMemCache":
            # Standard Libraries
            import fnmatch

            prefix = backend.make_key("")
            with _PROCESS_LOCK:
                stored = [key for key in list(backend._cache) if key.startswith(prefix)]
            names = [key[len(prefix):] for key in stored]
            return [name for name in names if fnmatch.fnmatchcase(name, pattern)]
    except Exception:
        logger.warning("Scan Processing cache keys could not be listed", exc_info=True)
    return None


def healthy() -> bool:
    """Whether the cache currently answers (a round trip, not just a quiet ``None``)."""
    backend = _backend()
    try:
        if is_redis(backend):
            return bool(backend.client.get_client(write=True).ping())
        probe = "scan_processing:health"
        backend.set(probe, 1, 30)
        return backend.get(probe) == 1
    except Exception:
        return False
