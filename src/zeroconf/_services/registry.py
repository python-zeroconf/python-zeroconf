"""A pure python implementation of multicast DNS service discovery.

Licensed under LGPL-2.1-or-later; see COPYING for details. This file is
part of a continuously modified work; modification dates are recorded
in the project's git history.
"""

from __future__ import annotations

from .._exceptions import ServiceNameAlreadyRegistered
from .info import ServiceInfo

try:
    from .._cython_compat import critical_section
except ImportError:  # pragma: no cover
    # Never reached: Cython only recognises the directive when it is imported from cython.
    from cython import critical_section  # type: ignore[no-redef]

_str = str
_ServiceInfo = ServiceInfo
_ServiceIndex = dict[str, dict[str, ServiceInfo]]


class ServiceRegistry:
    """A registry to keep track of services.

    The registry must only be accessed from
    the event loop as it is not thread safe.
    """

    __slots__ = ("_services", "has_entries", "servers", "types")

    def __init__(
        self,
    ) -> None:
        """Create the ServiceRegistry class."""
        self._services: dict[str, ServiceInfo] = {}
        self.types: _ServiceIndex = {}
        self.servers: _ServiceIndex = {}
        self.has_entries: bool = False

    def async_add(self, info: ServiceInfo) -> None:
        """Add a new service to the registry."""
        self._add(info)

    def async_get_info_name(self, name: str) -> ServiceInfo | None:
        """Return all ServiceInfo for the name."""
        return self._services.get(name)

    def async_get_infos_server(self, server: str) -> list[ServiceInfo]:
        """Return all ServiceInfo matching server."""
        return self._async_get_by_index(self.servers, server)

    def async_get_infos_type(self, type_: str) -> list[ServiceInfo]:
        """Return all ServiceInfo matching type."""
        return self._async_get_by_index(self.types, type_)

    def async_get_service_infos(self) -> list[ServiceInfo]:
        """Return all ServiceInfo."""
        return list(self._services.values())

    def async_get_types(self) -> list[str]:
        """Return all types."""
        return list(self.types)

    def async_remove(self, info: list[ServiceInfo] | ServiceInfo) -> None:
        """Remove a new service from the registry."""
        self._remove(info if isinstance(info, list) else [info])

    def async_update(self, info: ServiceInfo) -> None:
        """Update new service in the registry."""
        self._remove([info])
        self._add(info)

    def _add(self, info: ServiceInfo) -> None:
        """Add a new service under the lock."""
        with critical_section(info):
            key = info.key
            type_key = info.type.lower()
            server_key = info.server_key
        assert server_key is not None, "ServiceInfo must have a server"
        if key in self._services:
            raise ServiceNameAlreadyRegistered

        info.async_clear_cache()
        self._services[key] = info
        # insertion order matters: async_get_infos_type/server return registration order
        self.types.setdefault(type_key, {})[key] = info
        self.servers.setdefault(server_key, {})[key] = info
        self.has_entries = True

    def _async_get_by_index(self, records: _ServiceIndex, key: _str) -> list[_ServiceInfo]:
        """Return all ServiceInfo matching the index."""
        record_infos = records.get(key)
        if record_infos is None:
            return []
        return list(record_infos.values())

    def _remove(self, infos: list[_ServiceInfo]) -> None:
        """Remove a services under the lock."""
        for info in infos:
            with critical_section(info):
                key = info.key
            old_service_info = self._services.get(key)
            if old_service_info is None:
                continue
            with critical_section(old_service_info):
                type_key = old_service_info.type.lower()
                server_key = old_service_info.server_key
            assert server_key is not None
            type_bucket = self.types[type_key]
            del type_bucket[key]
            if not type_bucket:
                del self.types[type_key]
            server_bucket = self.servers[server_key]
            del server_bucket[key]
            if not server_bucket:
                del self.servers[server_key]
            del self._services[key]

        self.has_entries = bool(self._services)
