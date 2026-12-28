"""Backends for VRF segmentation enforcement."""

from typing import Protocol


class Backend(Protocol):
    def apply(self, vrfs):
        ...

    def read_back(self):
        ...


class NullBackend(Backend):
    """In-memory backend for deployments without an enforcement implementation."""

    def __init__(self):
        self._vrfs = []

    def apply(self, vrfs):
        self._vrfs = [
            {**vrf, "linuxTableId": vrf["vrfId"], "vppTableId": vrf["vrfId"]}
            for vrf in vrfs
        ]

    def read_back(self):
        return self._vrfs
