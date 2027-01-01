from __future__ import annotations

import json
import os
import stat
import threading
import time
import uuid
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class StorageError(RuntimeError):
    pass


_FILE_LOCKS: dict[str, threading.RLock] = {}
_FILE_LOCKS_GUARD = threading.Lock()


def _file_lock(path: Path) -> threading.RLock:
    key = str(path.resolve())
    with _FILE_LOCKS_GUARD:
        lock = _FILE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _FILE_LOCKS[key] = lock
        return lock


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate document key')
        result[key] = value
    return result


def _write_durable_document(path: Path, data: Any):
    """Private staged file, flushed before replacement; only new atomic writers."""
    payload = json.dumps(data, indent=2)
    temporary = path.with_name(f'.{path.name}.{uuid.uuid4().hex}.tmp')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        for attempt in range(6):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.05 * (attempt + 1))
        if os.name != 'nt':
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def _process_file_lock(path: Path):
    """Bounded inter-process lock for atomic document updates, not target locks."""
    lock_path = path.with_name(f'.{path.name}.lock')
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if os.fstat(descriptor).st_size == 0:
            os.write(descriptor, b'\0')
        deadline = time.monotonic() + 5
        while True:
            try:
                if os.name == 'nt':
                    import msvcrt
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise StorageError('Atomic document lock unavailable') from None
                time.sleep(0.02)
        try:
            yield
        finally:
            if os.name == 'nt':
                import msvcrt
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


class FileStorage:
    name = 'file'

    def __init__(self, config_dir: Path):
        self.config_dir = config_dir

    def read_json(self, path: Path, default: Any = None) -> Any:
        try:
            return json.loads(path.read_text(encoding='utf-8'))
        except Exception:
            return default

    def atomic_update_json(self, path: Path, default: Any, update):
        """Serialize read/modify/write across processes; corrupt state fails closed.

        update mutates the document and returns a separate result. Exceptions
        leave the original state untouched. All writers of this document must
        use this method; legacy write_json does not provide this transaction.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        with _file_lock(path), _process_file_lock(path):
            try:
                with path.open(encoding='utf-8') as stream:
                    data = json.load(stream, object_pairs_hook=_unique_json_object)
            except FileNotFoundError:
                data = deepcopy(default)
            except (OSError, ValueError):
                raise StorageError('Atomic document state unreadable') from None
            before = deepcopy(data)
            result = update(data)
            if data != before:
                _write_durable_document(path, data)
            return deepcopy(result)

    def write_json(self, path: Path, data: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _file_lock(path):
            tmp_path = path.with_name(f'.{path.name}.{uuid.uuid4().hex}.tmp')
            tmp_path.write_text(json.dumps(data, indent=2), encoding='utf-8')
            try:
                os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
            last_error: PermissionError | None = None
            for attempt in range(6):
                try:
                    os.replace(tmp_path, path)
                    return
                except PermissionError as exc:
                    last_error = exc
                    time.sleep(0.05 * (attempt + 1))
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            if last_error:
                raise last_error


class PostgresStorage:
    name = 'postgres'

    def __init__(self, database_url: str):
        if not database_url:
            raise StorageError('ZTF_DATABASE_URL is required when ZTF_STORAGE_BACKEND=postgres')
        try:
            import psycopg
            from psycopg.rows import dict_row
            from psycopg.types.json import Jsonb
        except ImportError as exc:
            raise StorageError(
                'PostgreSQL storage requires psycopg. Install requirements.txt or switch '
                'ZTF_STORAGE_BACKEND=file.'
            ) from exc

        self.database_url = database_url
        self._psycopg = psycopg
        self._dict_row = dict_row
        self._Jsonb = Jsonb
        self._ensure_schema()

    def _connect(self):
        return self._psycopg.connect(self.database_url, row_factory=self._dict_row)

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    create table if not exists ztf_documents (
                        name text primary key,
                        data jsonb not null,
                        updated_at timestamptz not null default now()
                    )
                    """
                )
                cur.execute(
                    """
                    create table if not exists ztf_audit_events (
                        id bigserial primary key,
                        ts timestamptz not null default now(),
                        level text not null,
                        msg text not null,
                        username text,
                        action text,
                        workflow text,
                        status text,
                        ip text,
                        event jsonb not null
                    )
                    """
                )
                cur.execute(
                    """
                    create table if not exists ztf_sessions (
                        token text primary key,
                        username text not null,
                        role text not null,
                        expires_at timestamptz not null,
                        created_at timestamptz not null default now()
                    )
                    """
                )
                cur.execute(
                    "create index if not exists idx_ztf_audit_ts on ztf_audit_events (ts desc)"
                )
                cur.execute(
                    "create index if not exists idx_ztf_audit_level on ztf_audit_events (level)"
                )
                cur.execute(
                    "create index if not exists idx_ztf_audit_username on ztf_audit_events (username)"
                )
                cur.execute(
                    "create index if not exists idx_ztf_sessions_expires on ztf_sessions (expires_at)"
                )

    @staticmethod
    def _document_name(path: Path) -> str:
        return path.name

    def read_json(self, path: Path, default: Any = None) -> Any:
        with self._connect() as conn:
            row = conn.execute(
                'select data from ztf_documents where name = %s',
                (self._document_name(path),),
            ).fetchone()
        return row['data'] if row else default

    def write_json(self, path: Path, data: Any) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                insert into ztf_documents (name, data, updated_at)
                values (%s, %s, now())
                on conflict (name) do update
                set data = excluded.data,
                    updated_at = now()
                """,
                (self._document_name(path), self._Jsonb(data)),
            )

    def atomic_update_json(self, path: Path, default: Any, update):
        """Lock one document row for a complete read/modify/write transaction."""
        name = self._document_name(path)
        with self._connect() as conn:
            conn.execute("set local lock_timeout = '5s'")
            conn.execute("set local statement_timeout = '10s'")
            conn.execute(
                'insert into ztf_documents (name, data) values (%s, %s) '
                'on conflict (name) do nothing', (name, self._Jsonb(deepcopy(default))),
            )
            row = conn.execute(
                'select data from ztf_documents where name = %s for update', (name,),
            ).fetchone()
            if row is None:
                raise StorageError('Atomic document state unavailable')
            data = row['data']
            before = deepcopy(data)
            result = update(data)
            if data != before:
                conn.execute(
                    'update ztf_documents set data = %s, updated_at = now() where name = %s',
                    (self._Jsonb(data), name),
                )
            return deepcopy(result)

    def append_audit_event(self, event: dict) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                insert into ztf_audit_events
                    (level, msg, username, action, workflow, status, ip, event)
                values
                    (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    str(event.get('level', 'INFO')),
                    str(event.get('msg', '')),
                    event.get('user'),
                    event.get('action'),
                    event.get('workflow'),
                    event.get('status'),
                    event.get('ip'),
                    self._Jsonb(event),
                ),
            )

    def read_audit_events(
        self,
        limit: int = 200,
        level: str = '',
        user: str = '',
        action: str = '',
        include_http: bool = True,
        include_routine: bool = True,
    ) -> list[dict]:
        level_filter = level.upper()
        user_filter = user.lower()
        action_filter = action.lower()
        action_needle = f'%{action_filter}%'
        with self._connect() as conn:
            rows = conn.execute(
                """
                select event
                from ztf_audit_events
                where (%s = '' or upper(level) = %s)
                  and (%s = '' or lower(username) = %s)
                  and (%s = '' or lower(msg) like %s or lower(coalesce(action, '')) like %s)
                  and (%s or coalesce(event->>'event', '') <> 'http_request')
                  and (%s or (
                        coalesce(event->>'event', '') not in ('scheduler_start')
                        and lower(msg) not in ('scheduler_start')
                  ))
                order by id desc
                limit %s
                """,
                (
                    level_filter, level_filter,
                    user_filter, user_filter,
                    action_filter, action_needle, action_needle,
                    include_http,
                    include_routine,
                    limit,
                ),
            ).fetchall()
        return [row['event'] for row in reversed(rows)]

    def create_session(self, token: str, username: str, role: str, expires_at: datetime) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                insert into ztf_sessions (token, username, role, expires_at)
                values (%s, %s, %s, %s)
                on conflict (token) do update
                set username = excluded.username,
                    role = excluded.role,
                    expires_at = excluded.expires_at
                """,
                (token, username, role, expires_at),
            )

    def get_session(self, token: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                select username, role, expires_at
                from ztf_sessions
                where token = %s
                  and expires_at > now()
                """,
                (token,),
            ).fetchone()
            if not row:
                conn.execute('delete from ztf_sessions where token = %s', (token,))
                return None
        return {'username': row['username'], 'role': row['role'], 'expires': row['expires_at']}

    def invalidate_session(self, token: str) -> None:
        with self._connect() as conn:
            conn.execute('delete from ztf_sessions where token = %s', (token,))

    def purge_expired_sessions(self) -> None:
        with self._connect() as conn:
            conn.execute('delete from ztf_sessions where expires_at <= now()')

    def cleanup_retention(self, audit_days: int = 90, execution_days: int = 180) -> None:
        with self._connect() as conn:
            if audit_days > 0:
                conn.execute(
                    "delete from ztf_audit_events where ts < now() - (%s::text || ' days')::interval",
                    (audit_days,),
                )
        self.purge_expired_sessions()
        if execution_days > 0:
            cutoff = datetime.now(timezone.utc) - timedelta(days=execution_days)
            self._prune_document_list('history.json', cutoff, ('timestamp', 'startedAt', 'createdAt'))
            self._prune_document_list('drift.json', cutoff, ('timestamp',))
            self._prune_document_list('approvals.json', cutoff, ('requestedAt', 'decidedAt'))
            self._prune_document_list('parallel_runs.json', cutoff, ('startedAt', 'finishedAt'))
            self._prune_document_list('jobs.json', cutoff, ('createdAt', 'startedAt', 'finishedAt'))

    def _prune_document_list(self, name: str, cutoff: datetime, date_keys: tuple[str, ...]) -> None:
        data = self.read_json(Path(name), [])
        if not isinstance(data, list):
            return

        def keep(item: dict) -> bool:
            if not isinstance(item, dict):
                return True
            for key in date_keys:
                value = item.get(key)
                if not value:
                    continue
                try:
                    parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
                    return parsed >= cutoff
                except ValueError:
                    continue
            return True

        pruned = [item for item in data if keep(item)]
        if len(pruned) != len(data):
            self.write_json(Path(name), pruned)


def create_storage(config_dir: Path) -> FileStorage | PostgresStorage:
    backend = os.environ.get('ZTF_STORAGE_BACKEND', 'file').strip().lower()
    if backend in ('', 'file', 'json'):
        return FileStorage(config_dir)
    if backend in ('postgres', 'postgresql', 'pg'):
        return PostgresStorage(os.environ.get('ZTF_DATABASE_URL', ''))
    raise StorageError(f'Unsupported ZTF_STORAGE_BACKEND: {backend}')
