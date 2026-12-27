"""Tests for running without the GIL."""

from __future__ import annotations

import asyncio
import os
import sys
import sysconfig

import pytest

pytestmark = pytest.mark.skipif(
    not sysconfig.get_config_var("Py_GIL_DISABLED"), reason="needs a free-threaded build"
)

_READ_FROM_THREADS = """
import threading, time

def run(write, read):
    deadline = time.monotonic() + 1
    errors = []

    def read_until_deadline():
        try:
            while time.monotonic() < deadline:
                read()
        except Exception as ex:
            errors.append(ex)

    threads = [threading.Thread(target=read_until_deadline) for _ in range(3)]
    for thread in threads:
        thread.start()
    while time.monotonic() < deadline:
        write()
    for thread in threads:
        thread.join()
    assert not errors, errors
"""

_CACHE_LOOKUP = """
from zeroconf import DNSCache, DNSService

NAME = "name._test._tcp.local."
cache = DNSCache()

def make_record():
    return DNSService(NAME, 33, 1, 120, 0, 0, 80, "host.local.")

def write():
    cache.async_add_records([make_record() for _ in range(50)])
    cache.async_remove_records([make_record()])

record = make_record()

def read():
    assert cache.get(record) in (None, record)
    assert cache.get_by_details(NAME, 33, 1) in (None, record)
    assert cache.get_all_by_details(NAME, 33, 1) in ([], [record])
    assert cache.entries_with_name(NAME) in ([], [record])
    assert cache.entries_with_server("host.local.") in ([], [record])

run(write, read)
"""

_SERVICE_INFO = """
import itertools
from zeroconf import ServiceInfo, instance_name_from_service_info

TYPE = "_test._tcp.local."
info = ServiceInfo(TYPE, f"name.{TYPE}", 80, server="host.local.", properties=b"\\x05a=000")
count = itertools.count()

def write():
    i = next(count)
    info.type = "".join(("_test._tcp", ".local."))
    info.name = f"name{i}.{TYPE}"
    info.server = f"host{i}.local."
    info.text = b"\\x05a=%03d" % (i % 1000)
    info.addresses = [bytes((127, 0, 0, i % 256))]

def read():
    assert info.dns_pointer(60).alias.startswith("name")
    assert info.dns_service(60).server.startswith("host")
    assert info.dns_text(60).text.startswith(b"\\x05a=")
    assert instance_name_from_service_info(info).startswith("name")
    info.dns_addresses(60)
    info.parsed_addresses()

run(write, read)
"""


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "code",
    [
        pytest.param("import zeroconf.asyncio", id="import"),
        pytest.param(_READ_FROM_THREADS + _CACHE_LOOKUP, id="cache"),
        pytest.param(_READ_FROM_THREADS + _SERVICE_INFO, id="service_info"),
    ],
)
async def test_without_the_gil(code: str) -> None:
    """The GIL stays off and threads never see freed memory."""
    code += "\nimport sys; sys.exit(sys._is_gil_enabled())"
    # The debug allocator overwrites freed memory, so using it crashes at once.
    env = {**os.environ, "PYTHONMALLOC": "mimalloc_debug"}
    process = await asyncio.create_subprocess_exec(sys.executable, "-c", code, env=env)
    await process.communicate()
    assert process.returncode == 0
