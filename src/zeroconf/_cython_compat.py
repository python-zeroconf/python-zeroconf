"""A pure python implementation of multicast DNS service discovery.

Licensed under LGPL-2.1-or-later; see COPYING for details. This file is
part of a continuously modified work; modification dates are recorded
in the project's git history.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from types import FunctionType
from typing import TYPE_CHECKING, Any, TypeVar, overload

if TYPE_CHECKING:
    from ._services.info import ServiceInfo

_CallableT = TypeVar("_CallableT", bound=Callable[..., Any])
_NULL_CONTEXT = nullcontext()


@overload
def critical_section(obj: _CallableT) -> _CallableT: ...  # pragma: no cover


@overload
def critical_section(obj: ServiceInfo) -> AbstractContextManager[None]: ...  # pragma: no cover


def critical_section(obj: Any) -> Any:
    """Stand in for ``cython.critical_section``, decorator or context manager, in pure Python."""
    return obj if isinstance(obj, FunctionType) else _NULL_CONTEXT
