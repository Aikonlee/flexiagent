"""Backends for application diversion policy enforcement."""

from typing import Protocol


class Backend(Protocol):
    def apply(self, policies):
        ...

    def read_back(self):
        ...


class NullBackend(Backend):
    """In-memory backend for deployments without an enforcement implementation."""

    def __init__(self):
        self._policies = []

    def apply(self, policies):
        self._policies = policies

    def read_back(self):
        return self._policies
