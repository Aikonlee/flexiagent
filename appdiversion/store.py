"""Persistence helpers for application diversion contract state."""


class AppDiversionSqliteStore:
    def __init__(self, db_file, db_cls=None):
        if db_cls is None:
            from fwsqlitedict import FwSqliteDict

            db_cls = FwSqliteDict
        try:
            self._db = db_cls(db_file, table_name="appdiversion")
        except TypeError:
            self._db = db_cls(db_file)

    def load(self):
        return self._db.get("state")

    def save(self, state):
        self._db["state"] = state
        commit = getattr(self._db, "commit", None)
        if callable(commit):
            commit()

    def close(self):
        close = getattr(self._db, "close", None)
        if callable(close):
            close()


class MemoryStore:
    def __init__(self):
        self._state = None

    def load(self):
        return self._state

    def save(self, state):
        self._state = state


class UnavailableStore(MemoryStore):
    def save(self, state):
        raise RuntimeError("appdiversion store unavailable")
