"""Unit tests for zeroconf._services.browser."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import time
import unittest
from threading import Event
from typing import cast
from unittest.mock import patch

import pytest

import zeroconf as r
import zeroconf._services.browser as _services_browser
from zeroconf import (
    DNSPointer,
    DNSQuestion,
    Zeroconf,
    _engine,
    const,
    current_time_millis,
    millis_to_seconds,
)
from zeroconf._services import ServiceStateChange
from zeroconf._services.browser import ServiceBrowser, _ScheduledPTRQuery
from zeroconf.asyncio import AsyncServiceBrowser, AsyncZeroconf

from .. import (
    QuestionHistoryWithoutSuppression,
    _inject_response,
    _restamp_cache,
    _wait_for,
    _wait_for_start,
    aaaa_response_packet,
    has_working_ipv6,
    make_service_info,
    mock_incoming_msg,
    time_changed_millis,
)

log = logging.getLogger("zeroconf")
original_logging_level = logging.NOTSET


def setup_module():
    global original_logging_level
    original_logging_level = log.level
    log.setLevel(logging.DEBUG)


def teardown_module():
    if original_logging_level != logging.NOTSET:
        log.setLevel(original_logging_level)


def test_service_browser_cancel_multiple_times(zc: Zeroconf) -> None:
    """Test we can cancel a ServiceBrowser multiple times before close."""

    # instantiate a zeroconf instance
    # start a browser
    type_ = "_hap._tcp.local."

    class MyServiceListener(r.ServiceListener):
        pass

    listener = MyServiceListener()

    browser = r.ServiceBrowser(zc, type_, None, listener)

    browser.cancel()
    browser.cancel()
    browser.cancel()


def test_service_browser_cancel_context_manager(zc: Zeroconf) -> None:
    """Test we can cancel a ServiceBrowser with it being used as a context manager."""

    # instantiate a zeroconf instance
    # start a browser
    type_ = "_hap._tcp.local."

    class MyServiceListener(r.ServiceListener):
        pass

    listener = MyServiceListener()

    browser = r.ServiceBrowser(zc, type_, None, listener)

    assert cast(bool, browser.done) is False

    with browser:
        pass

    # ensure call_soon_threadsafe in ServiceBrowser.cancel is run
    assert zc.loop is not None
    asyncio.run_coroutine_threadsafe(asyncio.sleep(0), zc.loop).result()

    assert cast(bool, browser.done) is True


def test_service_browser_cancel_multiple_times_after_close():
    """Test we can cancel a ServiceBrowser multiple times after close."""

    # instantiate a zeroconf instance
    zc = Zeroconf(interfaces=["127.0.0.1"])
    # start a browser
    type_ = "_hap._tcp.local."

    class MyServiceListener(r.ServiceListener):
        pass

    listener = MyServiceListener()

    browser = r.ServiceBrowser(zc, type_, None, listener)

    zc.close()

    browser.cancel()
    browser.cancel()
    browser.cancel()


def test_service_browser_started_after_zeroconf_closed():
    """Test starting a ServiceBrowser after close raises RuntimeError."""
    # instantiate a zeroconf instance
    zc = Zeroconf(interfaces=["127.0.0.1"])
    # start a browser
    type_ = "_hap._tcp.local."

    class MyServiceListener(r.ServiceListener):
        pass

    listener = MyServiceListener()
    zc.close()

    with pytest.raises(RuntimeError):
        r.ServiceBrowser(zc, type_, None, listener)


def test_multiple_instances_running_close():
    """Test we can shutdown multiple instances."""

    # instantiate a zeroconf instance
    zc = Zeroconf(interfaces=["127.0.0.1"])
    zc2 = Zeroconf(interfaces=["127.0.0.1"])
    zc3 = Zeroconf(interfaces=["127.0.0.1"])

    assert zc.loop != zc2.loop
    assert zc.loop != zc3.loop

    class MyServiceListener(r.ServiceListener):
        pass

    listener = MyServiceListener()

    zc2.add_service_listener("zca._hap._tcp.local.", listener)

    zc.close()
    zc2.remove_service_listener(listener)
    zc2.close()
    zc3.close()


class TestServiceBrowser(unittest.TestCase):
    def test_update_record(self):
        enable_ipv6 = has_working_ipv6() and not os.environ.get("SKIP_IPV6")

        service_name = "name._type._tcp.local."
        service_type = "_type._tcp.local."
        service_server = "ash-1.local."
        service_text = b"path=/~matt1/"
        service_address = "10.7.4.2"
        service_v6_address = "2001:db8::1"
        service_v6_second_address = "6001:db8::1"

        service_added_count = 0
        service_removed_count = 0
        service_updated_count = 0
        service_add_event = Event()
        service_removed_event = Event()
        service_updated_event = Event()

        class MyServiceListener(r.ServiceListener):
            def add_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
                nonlocal service_added_count
                service_added_count += 1
                service_add_event.set()

            def remove_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
                nonlocal service_removed_count
                service_removed_count += 1
                service_removed_event.set()

            def update_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
                nonlocal service_updated_count
                service_updated_count += 1
                service_info = zc.get_service_info(type_, name)
                assert socket.inet_aton(service_address) in service_info.addresses
                if enable_ipv6:
                    assert socket.inet_pton(
                        socket.AF_INET6, service_v6_address
                    ) in service_info.addresses_by_version(r.IPVersion.V6Only)
                    assert socket.inet_pton(
                        socket.AF_INET6, service_v6_second_address
                    ) in service_info.addresses_by_version(r.IPVersion.V6Only)
                assert service_info.text == service_text
                assert service_info.server.lower() == service_server.lower()
                service_updated_event.set()

        def mock_record_update_incoming_msg(
            service_state_change: r.ServiceStateChange,
        ) -> r.DNSIncoming:
            generated = r.DNSOutgoing(const._FLAGS_QR_RESPONSE)
            assert generated.is_response() is True

            ttl = 0 if service_state_change == r.ServiceStateChange.Removed else 120

            generated.add_answer_at_time(
                r.DNSText(
                    service_name,
                    const._TYPE_TXT,
                    const._CLASS_IN | const._CLASS_UNIQUE,
                    ttl,
                    service_text,
                ),
                0,
            )

            generated.add_answer_at_time(
                r.DNSService(
                    service_name,
                    const._TYPE_SRV,
                    const._CLASS_IN | const._CLASS_UNIQUE,
                    ttl,
                    0,
                    0,
                    80,
                    service_server,
                ),
                0,
            )

            # Send the IPv6 address first since we previously
            # had a bug where the IPv4 would be missing if the
            # IPv6 was seen first
            if enable_ipv6:
                generated.add_answer_at_time(
                    r.DNSAddress(
                        service_server,
                        const._TYPE_AAAA,
                        const._CLASS_IN | const._CLASS_UNIQUE,
                        ttl,
                        socket.inet_pton(socket.AF_INET6, service_v6_address),
                    ),
                    0,
                )
                generated.add_answer_at_time(
                    r.DNSAddress(
                        service_server,
                        const._TYPE_AAAA,
                        const._CLASS_IN | const._CLASS_UNIQUE,
                        ttl,
                        socket.inet_pton(socket.AF_INET6, service_v6_second_address),
                    ),
                    0,
                )
            generated.add_answer_at_time(
                r.DNSAddress(
                    service_server,
                    const._TYPE_A,
                    const._CLASS_IN | const._CLASS_UNIQUE,
                    ttl,
                    socket.inet_aton(service_address),
                ),
                0,
            )

            generated.add_answer_at_time(
                r.DNSPointer(service_type, const._TYPE_PTR, const._CLASS_IN, ttl, service_name),
                0,
            )

            return r.DNSIncoming(generated.packets()[0])

        zeroconf = r.Zeroconf(interfaces=["127.0.0.1"])
        service_browser = r.ServiceBrowser(zeroconf, service_type, listener=MyServiceListener())

        try:
            wait_time = 3

            # service added
            _inject_response(zeroconf, mock_record_update_incoming_msg(r.ServiceStateChange.Added))
            service_add_event.wait(wait_time)
            assert service_added_count == 1
            assert service_updated_count == 0
            assert service_removed_count == 0

            # service SRV updated
            service_updated_event.clear()
            service_server = "spare-rig.local."
            _inject_response(zeroconf, mock_record_update_incoming_msg(r.ServiceStateChange.Updated))
            service_updated_event.wait(wait_time)
            assert service_added_count == 1
            assert service_updated_count == 1
            assert service_removed_count == 0

            # service TXT updated
            service_updated_event.clear()
            service_text = b"path=/~matt2/"
            _inject_response(zeroconf, mock_record_update_incoming_msg(r.ServiceStateChange.Updated))
            service_updated_event.wait(wait_time)
            assert service_added_count == 1
            assert service_updated_count == 2
            assert service_removed_count == 0

            # service TXT updated - duplicate update should not trigger another service_updated
            service_updated_event.clear()
            service_text = b"path=/~matt2/"
            _inject_response(zeroconf, mock_record_update_incoming_msg(r.ServiceStateChange.Updated))
            # Negative assertion: a duplicate update must NOT fire the listener. The wait
            # always times out, so keep the budget short rather than reusing wait_time.
            service_updated_event.wait(0.3)
            assert service_added_count == 1
            assert service_updated_count == 2
            assert service_removed_count == 0

            # service A updated
            service_updated_event.clear()
            service_address = "10.7.4.3"
            # Verify we match on uppercase
            service_server = service_server.upper()
            _inject_response(zeroconf, mock_record_update_incoming_msg(r.ServiceStateChange.Updated))
            service_updated_event.wait(wait_time)
            assert service_added_count == 1
            assert service_updated_count == 3
            assert service_removed_count == 0

            # service all updated
            service_updated_event.clear()
            service_server = "ash-3.local."
            service_text = b"path=/~matt3/"
            service_address = "10.7.4.3"
            _inject_response(zeroconf, mock_record_update_incoming_msg(r.ServiceStateChange.Updated))
            service_updated_event.wait(wait_time)
            assert service_added_count == 1
            assert service_updated_count == 4
            assert service_removed_count == 0

            # service removed
            _inject_response(zeroconf, mock_record_update_incoming_msg(r.ServiceStateChange.Removed))
            service_removed_event.wait(wait_time)
            assert service_added_count == 1
            assert service_updated_count == 4
            assert service_removed_count == 1

        finally:
            assert len(zeroconf.listeners) == 1
            service_browser.cancel()
            time.sleep(0.2)
            assert len(zeroconf.listeners) == 0
            zeroconf.remove_all_service_listeners()
            zeroconf.close()


class TestServiceBrowserMultipleTypes(unittest.TestCase):
    def test_update_record(self):
        service_names = [
            "name2._type2._tcp.local.",
            "name._type._tcp.local.",
            "name._type._udp.local",
        ]
        service_types = ["_type2._tcp.local.", "_type._tcp.local.", "_type._udp.local."]

        service_added_count = 0
        service_removed_count = 0
        service_add_event = Event()
        service_removed_event = Event()

        class MyServiceListener(r.ServiceListener):
            def add_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
                nonlocal service_added_count
                service_added_count += 1
                if service_added_count == 3:
                    service_add_event.set()

            def remove_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
                nonlocal service_removed_count
                service_removed_count += 1
                if service_removed_count == 3:
                    service_removed_event.set()

        def mock_record_update_incoming_msg(
            service_state_change: r.ServiceStateChange,
            service_type: str,
            service_name: str,
            ttl: int,
        ) -> r.DNSIncoming:
            generated = r.DNSOutgoing(const._FLAGS_QR_RESPONSE)
            generated.add_answer_at_time(
                r.DNSPointer(service_type, const._TYPE_PTR, const._CLASS_IN, ttl, service_name),
                0,
            )
            return r.DNSIncoming(generated.packets()[0])

        zeroconf = r.Zeroconf(interfaces=["127.0.0.1"])
        service_browser = r.ServiceBrowser(zeroconf, service_types, listener=MyServiceListener())

        try:
            wait_time = 3

            # all three services added
            _inject_response(
                zeroconf,
                mock_record_update_incoming_msg(
                    r.ServiceStateChange.Added, service_types[0], service_names[0], 120
                ),
            )
            _inject_response(
                zeroconf,
                mock_record_update_incoming_msg(
                    r.ServiceStateChange.Added, service_types[1], service_names[1], 120
                ),
            )
            time.sleep(0.1)

            called_with_refresh_time_check = False

            def _mock_get_expiration_time(self, percent):
                nonlocal called_with_refresh_time_check
                if percent == const._EXPIRE_REFRESH_TIME_PERCENT:
                    called_with_refresh_time_check = True
                    return 0
                return self.created + percent * self.ttl * 10

            # Set an expire time that will force a refresh
            with patch("zeroconf.DNSRecord.get_expiration_time", new=_mock_get_expiration_time):
                _inject_response(
                    zeroconf,
                    mock_record_update_incoming_msg(
                        r.ServiceStateChange.Added,
                        service_types[0],
                        service_names[0],
                        120,
                    ),
                )
                # Add the last record after updating the first one
                # to ensure the service_add_event only gets set
                # after the update
                _inject_response(
                    zeroconf,
                    mock_record_update_incoming_msg(
                        r.ServiceStateChange.Added,
                        service_types[2],
                        service_names[2],
                        120,
                    ),
                )
                service_add_event.wait(wait_time)
            assert called_with_refresh_time_check is True
            assert service_added_count == 3
            assert service_removed_count == 0

            _inject_response(
                zeroconf,
                mock_record_update_incoming_msg(
                    r.ServiceStateChange.Updated, service_types[0], service_names[0], 0
                ),
            )

            # all three services removed
            _inject_response(
                zeroconf,
                mock_record_update_incoming_msg(
                    r.ServiceStateChange.Removed, service_types[0], service_names[0], 0
                ),
            )
            _inject_response(
                zeroconf,
                mock_record_update_incoming_msg(
                    r.ServiceStateChange.Removed, service_types[1], service_names[1], 0
                ),
            )
            _inject_response(
                zeroconf,
                mock_record_update_incoming_msg(
                    r.ServiceStateChange.Removed, service_types[2], service_names[2], 0
                ),
            )
            service_removed_event.wait(wait_time)
            assert service_added_count == 3
            assert service_removed_count == 3
        except TypeError:
            # Cannot be patched with cython as get_expiration_time is immutable
            pass

        finally:
            assert len(zeroconf.listeners) == 1
            service_browser.cancel()
            time.sleep(0.2)
            assert len(zeroconf.listeners) == 0
            zeroconf.remove_all_service_listeners()
            zeroconf.close()


def test_first_query_delay():
    """Verify the first query is delayed.

    https://datatracker.ietf.org/doc/html/rfc6762#section-5.2
    """
    type_ = "_http._tcp.local."
    zeroconf_browser = Zeroconf(interfaces=["127.0.0.1"])
    _wait_for_start(zeroconf_browser)

    # we are going to patch the zeroconf send to check query transmission
    old_send = zeroconf_browser.async_send

    first_query_time = None

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT):
        nonlocal first_query_time
        if first_query_time is None:
            first_query_time = current_time_millis()
        old_send(out, addr=addr, port=port)

    # patch the zeroconf send
    with patch.object(zeroconf_browser, "async_send", send):
        # dummy service callback
        def on_service_state_change(zeroconf, service_type, state_change, name):
            pass

        start_time = current_time_millis()
        browser = ServiceBrowser(zeroconf_browser, type_, [on_service_state_change])
        time.sleep(millis_to_seconds(_services_browser._FIRST_QUERY_DELAY_RANDOM_INTERVAL[1] + 5))
        try:
            assert (
                current_time_millis() - start_time > _services_browser._FIRST_QUERY_DELAY_RANDOM_INTERVAL[0]
            )
        finally:
            browser.cancel()
            zeroconf_browser.close()


@pytest.mark.asyncio
async def test_asking_default_is_asking_qm_questions_after_the_first_qu(quick_timing: None) -> None:
    """Verify the service browser's first questions are QU and refresh queries are QM."""
    service_added = asyncio.Event()
    service_removed = asyncio.Event()
    unexpected_ttl = asyncio.Event()
    got_query = asyncio.Event()

    type_ = "_http._tcp.local."
    registration_name = f"xxxyyy.{type_}"

    def on_service_state_change(zeroconf, service_type, state_change, name):
        if name == registration_name:
            if state_change is ServiceStateChange.Added:
                service_added.set()
            elif state_change is ServiceStateChange.Removed:
                service_removed.set()

    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_browser = aiozc.zeroconf
    zeroconf_browser.question_history = QuestionHistoryWithoutSuppression()
    await zeroconf_browser.async_wait_for_start()

    # we are going to patch the zeroconf send to check packet sizes
    old_send = zeroconf_browser.async_send

    expected_ttl = const._DNS_OTHER_TTL
    questions: list[list[DNSQuestion]] = []

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT, v6_flow_scope=()):
        pout = r.DNSIncoming(out.packets()[0])
        questions.append(pout.questions)
        got_query.set()
        old_send(out, addr=addr, port=port, v6_flow_scope=v6_flow_scope)

    assert len(zeroconf_browser.engine.protocols) == 2

    aio_zeroconf_registrar = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_registrar = aio_zeroconf_registrar.zeroconf
    await aio_zeroconf_registrar.zeroconf.async_wait_for_start()

    assert len(zeroconf_registrar.engine.protocols) == 2
    # patch the zeroconf send so we can capture what is being sent
    with patch.object(zeroconf_browser, "async_send", send):
        service_added = asyncio.Event()
        service_removed = asyncio.Event()

        browser = AsyncServiceBrowser(zeroconf_browser, type_, [on_service_state_change])
        info = make_service_info(type_, registration_name, properties={"path": "/healthz/"})
        task = await aio_zeroconf_registrar.async_register_service(info)
        await task
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(service_added.wait(), 1)
            assert service_added.is_set()
            # Make sure the startup queries are sent
            original_now = loop.time()
            now_millis = original_now * 1000
            for query_count in range(_services_browser.STARTUP_QUERIES):
                now_millis += (2**query_count) * 1000
                time_changed_millis(now_millis)

            got_query.clear()
            now_millis = original_now * 1000
            assert not unexpected_ttl.is_set()
            # Move time forward past when the TTL is no longer
            # fresh (AKA 75% of the TTL)
            now_millis += (expected_ttl * 1000) * 0.80
            time_changed_millis(now_millis)

            await asyncio.wait_for(got_query.wait(), 1)
            assert not unexpected_ttl.is_set()

            assert len(questions) == _services_browser.STARTUP_QUERIES + 1
            # The first question should be QU to try to
            # populate the known answers and limit the impact
            # of the QM questions that follow. We still
            # have to ask QM questions for the startup queries
            # because some devices will not respond to QU
            assert questions[0][0].unicast is True
            # The remaining questions should be QM questions
            for question in questions[1:]:
                assert question[0].unicast is False
            # Don't remove service, allow close() to cleanup
        finally:
            await aio_zeroconf_registrar.async_close()
            await asyncio.wait_for(service_removed.wait(), 1)
            assert service_removed.is_set()
            await browser.async_cancel()
            await aiozc.async_close()


@pytest.mark.asyncio
async def test_ttl_refresh_cancelled_rescue_query(quick_timing: None) -> None:
    """Verify seeing a name again cancels the rescue query."""
    service_added = asyncio.Event()
    service_removed = asyncio.Event()
    unexpected_ttl = asyncio.Event()
    got_query = asyncio.Event()

    type_ = "_http._tcp.local."
    registration_name = f"xxxyyy.{type_}"

    def on_service_state_change(zeroconf, service_type, state_change, name):
        if name == registration_name:
            if state_change is ServiceStateChange.Added:
                service_added.set()
            elif state_change is ServiceStateChange.Removed:
                service_removed.set()

    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_browser = aiozc.zeroconf
    zeroconf_browser.question_history = QuestionHistoryWithoutSuppression()
    await zeroconf_browser.async_wait_for_start()

    # we are going to patch the zeroconf send to check packet sizes
    old_send = zeroconf_browser.async_send

    expected_ttl = const._DNS_OTHER_TTL
    packets = []

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT, v6_flow_scope=()):
        pout = r.DNSIncoming(out.packets()[0])
        packets.append(pout)
        got_query.set()
        old_send(out, addr=addr, port=port, v6_flow_scope=v6_flow_scope)

    assert len(zeroconf_browser.engine.protocols) == 2

    aio_zeroconf_registrar = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_registrar = aio_zeroconf_registrar.zeroconf
    await aio_zeroconf_registrar.zeroconf.async_wait_for_start()

    assert len(zeroconf_registrar.engine.protocols) == 2
    # patch the zeroconf send so we can capture what is being sent
    with patch.object(zeroconf_browser, "async_send", send):
        service_added = asyncio.Event()
        service_removed = asyncio.Event()

        browser = AsyncServiceBrowser(zeroconf_browser, type_, [on_service_state_change])
        info = make_service_info(type_, registration_name, properties={"path": "/healthz/"})
        task = await aio_zeroconf_registrar.async_register_service(info)
        await task
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(service_added.wait(), 1)
            assert service_added.is_set()
            # Make sure the startup queries are sent
            original_now = loop.time()
            now_millis = original_now * 1000
            for query_count in range(_services_browser.STARTUP_QUERIES):
                now_millis += (2**query_count) * 1000
                time_changed_millis(now_millis)

            now_millis = original_now * 1000
            assert not unexpected_ttl.is_set()
            await asyncio.wait_for(got_query.wait(), 1)
            got_query.clear()
            assert len(packets) == _services_browser.STARTUP_QUERIES
            packets.clear()

            # Move time forward past when the TTL is no longer
            # fresh (AKA 75% of the TTL)
            now_millis += (expected_ttl * 1000) * 0.80
            # Inject a response that will reschedule
            # the rescue query so it does not happen
            with patch("time.monotonic", return_value=now_millis / 1000):
                zeroconf_browser.record_manager.async_updates_from_response(
                    mock_incoming_msg([info.dns_pointer()]),
                )

            time_changed_millis(now_millis)
            await asyncio.sleep(0)

            # Verify we did not send a rescue query
            assert not packets

            # We should still get a rescue query once the rescheduled
            # query time is reached
            now_millis += (expected_ttl * 1000) * 0.76
            time_changed_millis(now_millis)
            await asyncio.wait_for(got_query.wait(), 1)
            assert len(packets) == 1
            # Don't remove service, allow close() to cleanup
        finally:
            await aio_zeroconf_registrar.async_close()
            await asyncio.wait_for(service_removed.wait(), 1)
            assert service_removed.is_set()
            await browser.async_cancel()
            await aiozc.async_close()


@pytest.mark.asyncio
async def test_asking_qm_questions():
    """Verify explicitly asking QM questions."""
    type_ = "_quservice._tcp.local."
    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_browser = aiozc.zeroconf
    await zeroconf_browser.async_wait_for_start()
    # we are going to patch the zeroconf send to check query transmission
    old_send = zeroconf_browser.async_send

    first_outgoing = None

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT):
        nonlocal first_outgoing
        if first_outgoing is None:
            first_outgoing = out
        old_send(out, addr=addr, port=port)

    # patch the zeroconf send
    with patch.object(zeroconf_browser, "async_send", send):
        # dummy service callback
        def on_service_state_change(zeroconf, service_type, state_change, name):
            pass

        browser = AsyncServiceBrowser(
            zeroconf_browser,
            type_,
            [on_service_state_change],
            question_type=r.DNSQuestionType.QM,
        )
        await asyncio.sleep(millis_to_seconds(_services_browser._FIRST_QUERY_DELAY_RANDOM_INTERVAL[1] + 5))
        try:
            assert first_outgoing.questions[0].unicast is False  # type: ignore[union-attr]
        finally:
            await browser.async_cancel()
            await aiozc.async_close()


@pytest.mark.asyncio
async def test_asking_qu_questions():
    """Verify the service browser can ask QU questions."""
    type_ = "_quservice._tcp.local."
    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_browser = aiozc.zeroconf
    await zeroconf_browser.async_wait_for_start()

    # we are going to patch the zeroconf send to check query transmission
    old_send = zeroconf_browser.async_send

    first_outgoing = None

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT):
        nonlocal first_outgoing
        if first_outgoing is None:
            first_outgoing = out
        old_send(out, addr=addr, port=port)

    # patch the zeroconf send
    with patch.object(zeroconf_browser, "async_send", send):
        # dummy service callback
        def on_service_state_change(zeroconf, service_type, state_change, name):
            pass

        browser = AsyncServiceBrowser(
            zeroconf_browser,
            type_,
            [on_service_state_change],
            question_type=r.DNSQuestionType.QU,
        )
        await asyncio.sleep(millis_to_seconds(_services_browser._FIRST_QUERY_DELAY_RANDOM_INTERVAL[1] + 5))
        try:
            assert first_outgoing.questions[0].unicast is True  # type: ignore[union-attr]
        finally:
            await browser.async_cancel()
            await aiozc.async_close()


def test_legacy_record_update_listener(zc: Zeroconf, quick_timing: None) -> None:
    """Test a RecordUpdateListener that does not implement update_records."""

    # instantiate a zeroconf instance
    with pytest.raises(RuntimeError):
        r.RecordUpdateListener().update_record(
            zc,
            0,
            r.DNSRecord("irrelevant", const._TYPE_SRV, const._CLASS_IN, const._DNS_HOST_TTL),
        )

    updates = []

    class LegacyRecordUpdateListener(r.RecordUpdateListener):
        """A RecordUpdateListener that does not implement update_records."""

        def update_record(self, zc: Zeroconf, now: float, record: r.DNSRecord) -> None:
            updates.append(record)

    listener = LegacyRecordUpdateListener()

    zc.add_listener(listener, None)

    # dummy service callback
    def on_service_state_change(zeroconf, service_type, state_change, name):
        pass

    # start a browser
    type_ = "_homeassistant._tcp.local."
    name = "MyTestHome"
    browser = ServiceBrowser(zc, type_, [on_service_state_change])

    info_service = make_service_info(type_, f"{name}.{type_}", properties={"path": "/healthz/"})

    zc.register_service(info_service)

    time.sleep(0.001)

    browser.cancel()

    assert updates
    assert len([isinstance(update, r.DNSPointer) and update.name == type_ for update in updates]) >= 1

    zc.remove_listener(listener)
    # Removing a second time should not throw
    zc.remove_listener(listener)


def test_service_browser_is_aware_of_port_changes(zc: Zeroconf) -> None:
    """Test that the ServiceBrowser is aware of port changes."""

    # instantiate a zeroconf instance
    # start a browser
    type_ = "_hap._tcp.local."
    registration_name = f"xxxyyy.{type_}"

    callbacks = []

    # dummy service callback
    def on_service_state_change(zeroconf, service_type, state_change, name):
        """Dummy callback."""
        if name == registration_name:
            callbacks.append((service_type, state_change, name))

    browser = ServiceBrowser(zc, type_, [on_service_state_change])

    desc = {"path": "/healthz/"}
    address_parsed = "10.7.4.2"
    address = socket.inet_aton(address_parsed)
    info = make_service_info(type_, registration_name, properties=desc, addresses=[address])

    _inject_response(
        zc,
        mock_incoming_msg(
            [
                info.dns_pointer(),
                info.dns_service(),
                info.dns_text(),
                *info.dns_addresses(),
            ]
        ),
    )
    time.sleep(0.1)

    assert callbacks == [("_hap._tcp.local.", ServiceStateChange.Added, "xxxyyy._hap._tcp.local.")]
    service_info = zc.get_service_info(type_, registration_name)
    assert service_info is not None
    assert service_info.port == 80

    info.port = 400
    info._dns_service_cache = None  # we are mutating the record so clear the cache

    _inject_response(
        zc,
        mock_incoming_msg([info.dns_service()]),
    )
    time.sleep(0.1)

    assert callbacks == [
        ("_hap._tcp.local.", ServiceStateChange.Added, "xxxyyy._hap._tcp.local."),
        ("_hap._tcp.local.", ServiceStateChange.Updated, "xxxyyy._hap._tcp.local."),
    ]
    service_info = zc.get_service_info(type_, registration_name)
    assert service_info is not None
    assert service_info.port == 400
    browser.cancel()


def test_service_browser_listeners_update_service(zc: Zeroconf) -> None:
    """Test that the ServiceBrowser ServiceListener that implements update_service."""

    # instantiate a zeroconf instance
    # start a browser
    type_ = "_hap._tcp.local."
    registration_name = f"xxxyyy.{type_}"
    callbacks = []

    class MyServiceListener(r.ServiceListener):
        def add_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("add", type_, name))

        def remove_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("remove", type_, name))

        def update_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("update", type_, name))

    listener = MyServiceListener()

    browser = r.ServiceBrowser(zc, type_, None, listener)

    desc = {"path": "/healthz/"}
    address_parsed = "10.7.4.2"
    address = socket.inet_aton(address_parsed)
    info = make_service_info(type_, registration_name, properties=desc, addresses=[address])

    _inject_response(
        zc,
        mock_incoming_msg(
            [
                info.dns_pointer(),
                info.dns_service(),
                info.dns_text(),
                *info.dns_addresses(),
            ]
        ),
    )
    time.sleep(0.2)
    info._dns_service_cache = None  # we are mutating the record so clear the cache

    info.port = 400
    _inject_response(
        zc,
        mock_incoming_msg([info.dns_service()]),
    )
    time.sleep(0.2)

    assert callbacks == [
        ("add", type_, registration_name),
        ("update", type_, registration_name),
    ]
    browser.cancel()


def test_service_browser_listeners_no_update_service(zc: Zeroconf) -> None:
    """A listener that ignores update events records only add/remove callbacks."""

    # instantiate a zeroconf instance
    # start a browser
    type_ = "_hap._tcp.local."
    registration_name = f"xxxyyy.{type_}"
    callbacks = []

    class MyServiceListener(r.ServiceListener):
        def add_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("add", type_, name))

        def remove_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("remove", type_, name))

        def update_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            pass

    listener = MyServiceListener()

    browser = r.ServiceBrowser(zc, type_, None, listener)

    desc = {"path": "/healthz/"}
    address_parsed = "10.7.4.2"
    address = socket.inet_aton(address_parsed)
    info = make_service_info(type_, registration_name, properties=desc, addresses=[address])

    _inject_response(
        zc,
        mock_incoming_msg(
            [
                info.dns_pointer(),
                info.dns_service(),
                info.dns_text(),
                *info.dns_addresses(),
            ]
        ),
    )
    time.sleep(0.2)
    info.port = 400
    info._dns_service_cache = None  # we are mutating the record so clear the cache

    _inject_response(
        zc,
        mock_incoming_msg([info.dns_service()]),
    )
    time.sleep(0.2)

    assert callbacks == [
        ("add", type_, registration_name),
    ]
    browser.cancel()


def test_service_browser_nsec_record_does_not_trigger_update(zc: Zeroconf) -> None:
    """NSEC records assert non-existence and must not fire ServiceStateChange.Updated."""
    type_ = "_hap._tcp.local."
    registration_name = f"xxxyyy.{type_}"
    callbacks: list[tuple[str, str, str]] = []
    service_added = Event()

    class MyServiceListener(r.ServiceListener):
        def add_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("add", type_, name))
                service_added.set()

        def remove_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("remove", type_, name))

        def update_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("update", type_, name))

    listener = MyServiceListener()
    browser = r.ServiceBrowser(zc, type_, None, listener)
    try:
        desc = {"path": "/healthz/"}
        address = socket.inet_aton("10.7.4.2")
        info = make_service_info(type_, registration_name, properties=desc, addresses=[address])

        _inject_response(
            zc,
            mock_incoming_msg(
                [
                    info.dns_pointer(),
                    info.dns_service(),
                    info.dns_text(),
                    *info.dns_addresses(),
                ]
            ),
        )
        assert service_added.wait(timeout=5), "add_service callback never fired"

        # NSEC inject runs synchronously through the event loop; once
        # _inject_response returns, async_update_records has already
        # decided not to enqueue a callback for the NSEC record.
        _inject_response(
            zc,
            mock_incoming_msg(
                [
                    r.DNSNsec(
                        registration_name,
                        const._TYPE_NSEC,
                        const._CLASS_IN | const._CLASS_UNIQUE,
                        const._DNS_OTHER_TTL,
                        registration_name,
                        [const._TYPE_AAAA],
                    ),
                ]
            ),
        )

        assert callbacks == [("add", type_, registration_name)]
    finally:
        browser.cancel()


def test_service_browser_uses_non_strict_names(zc: Zeroconf) -> None:
    """Verify we can look for technically invalid names as we cannot change what others do."""

    # dummy service callback
    def on_service_state_change(zeroconf, service_type, state_change, name):
        pass

    browser = ServiceBrowser(zc, ["_tivo-videostream._tcp.local."], [on_service_state_change])
    browser.cancel()

    # Still fail on completely invalid
    with pytest.raises(r.BadTypeInNameException):
        browser = ServiceBrowser(zc, ["tivo-videostream._tcp.local."], [on_service_state_change])


def test_group_ptr_queries_with_known_answers():
    questions_with_known_answers: _services_browser._QuestionWithKnownAnswers = {}
    now = current_time_millis()
    for i in range(120):
        name = f"_hap{i}._tcp._local."
        questions_with_known_answers[DNSQuestion(name, const._TYPE_PTR, const._CLASS_IN)] = {
            DNSPointer(
                name,
                const._TYPE_PTR,
                const._CLASS_IN,
                4500,
                f"zoo{counter}.{name}",
            )
            for counter in range(i)
        }
    outs = _services_browser.group_ptr_queries_with_known_answers(now, True, questions_with_known_answers)
    for out in outs:
        packets = out.packets()
        # If we generate multiple packets there must
        # only be one question
        assert len(packets) == 1 or len(out.questions) == 1


# This test uses asyncio because it needs to access the cache directly
# which is not threadsafe
@pytest.mark.asyncio
async def test_generate_service_query_suppress_duplicate_questions():
    """Generate a service query for sending with zeroconf.send."""
    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    zc = aiozc.zeroconf
    now = current_time_millis()
    name = "_suppresstest._tcp.local."
    question = r.DNSQuestion(name, const._TYPE_PTR, const._CLASS_IN)
    answer = r.DNSPointer(
        name,
        const._TYPE_PTR,
        const._CLASS_IN,
        10000,
        f"known-to-other.{name}",
    )
    other_known_answers: set[r.DNSRecord] = {answer}
    zc.question_history.add_question_at_time(question, now, other_known_answers)
    assert zc.question_history.suppresses(question, now, other_known_answers)

    # The known answer list is different, do not suppress
    outs = _services_browser.generate_service_query(zc, now, {name}, multicast=True, question_type=None)
    assert outs

    zc.cache.async_add_records([answer])
    # The known answer list contains all the asked questions in the history
    # we should suppress

    outs = _services_browser.generate_service_query(zc, now, {name}, multicast=True, question_type=None)
    assert not outs

    # We do not suppress once the question history expires
    outs = _services_browser.generate_service_query(
        zc, now + 1000, {name}, multicast=True, question_type=None
    )
    assert outs

    # We do not suppress QU queries ever
    outs = _services_browser.generate_service_query(zc, now, {name}, multicast=False, question_type=None)
    assert outs

    zc.question_history.async_expire(now + 2000)
    # No suppression after clearing the history
    outs = _services_browser.generate_service_query(zc, now, {name}, multicast=True, question_type=None)
    assert outs

    # The previous query we just sent is still remembered and
    # the next one is suppressed
    outs = _services_browser.generate_service_query(zc, now, {name}, multicast=True, question_type=None)
    assert not outs

    await aiozc.async_close()


@pytest.mark.asyncio
async def test_query_scheduler():
    delay = const._BROWSER_TIME
    types_ = {"_hap._tcp.local.", "_http._tcp.local."}
    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    await aiozc.zeroconf.async_wait_for_start()
    zc = aiozc.zeroconf
    sends: list[r.DNSIncoming] = []

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT, v6_flow_scope=()):
        pout = r.DNSIncoming(out.packets()[0])
        sends.append(pout)

    query_scheduler = _services_browser.QueryScheduler(zc, types_, None, 0, True, delay, (0, 0), None)
    loop = asyncio.get_running_loop()

    # patch the zeroconf send so we can capture what is being sent
    with patch.object(zc, "async_send", send):
        query_scheduler.start(loop)

        original_now = loop.time()
        now_millis = original_now * 1000
        for query_count in range(_services_browser.STARTUP_QUERIES):
            now_millis += (2**query_count) * 1000
            time_changed_millis(now_millis)

        ptr_record = r.DNSPointer(
            "_hap._tcp.local.",
            const._TYPE_PTR,
            const._CLASS_IN,
            const._DNS_OTHER_TTL,
            "zoomer._hap._tcp.local.",
        )
        ptr2_record = r.DNSPointer(
            "_hap._tcp.local.",
            const._TYPE_PTR,
            const._CLASS_IN,
            const._DNS_OTHER_TTL,
            "disappear._hap._tcp.local.",
        )

        query_scheduler.reschedule_ptr_first_refresh(ptr_record)
        expected_when_time = ptr_record.get_expiration_time(const._EXPIRE_REFRESH_TIME_PERCENT)
        expected_expire_time = ptr_record.get_expiration_time(100)
        ptr_query = _ScheduledPTRQuery(
            ptr_record.alias,
            ptr_record.name,
            int(ptr_record.ttl),
            expected_expire_time,
            expected_when_time,
        )
        assert query_scheduler._query_heap == [ptr_query]

        query_scheduler.reschedule_ptr_first_refresh(ptr2_record)
        expected_when_time = ptr2_record.get_expiration_time(const._EXPIRE_REFRESH_TIME_PERCENT)
        expected_expire_time = ptr2_record.get_expiration_time(100)
        ptr2_query = _ScheduledPTRQuery(
            ptr2_record.alias,
            ptr2_record.name,
            int(ptr2_record.ttl),
            expected_expire_time,
            expected_when_time,
        )

        assert query_scheduler._query_heap == [ptr_query, ptr2_query]

        # Simulate PTR one goodbye

        query_scheduler.cancel_ptr_refresh(ptr_record)
        ptr_query.cancelled = True

        assert query_scheduler._query_heap == [ptr_query, ptr2_query]
        assert query_scheduler._query_heap[0].cancelled is True
        assert query_scheduler._query_heap[1].cancelled is False

        # Move time forward past when the TTL is no longer
        # fresh (AKA 75% of the TTL)
        now_millis += (ptr2_record.ttl * 1000) * 0.80
        time_changed_millis(now_millis)
        assert len(query_scheduler._query_heap) == 1
        first_heap = query_scheduler._query_heap[0]
        assert first_heap.cancelled is False
        assert first_heap.alias == ptr2_record.alias

        # Move time forward past when the record expires
        now_millis += (ptr2_record.ttl * 1000) * 0.20
        time_changed_millis(now_millis)
        assert len(query_scheduler._query_heap) == 0

    await aiozc.async_close()


@pytest.mark.asyncio
async def test_query_scheduler_rescue_records():
    delay = const._BROWSER_TIME
    types_ = {"_hap._tcp.local.", "_http._tcp.local."}
    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    await aiozc.zeroconf.async_wait_for_start()
    zc = aiozc.zeroconf
    sends: list[r.DNSIncoming] = []

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT, v6_flow_scope=()):
        pout = r.DNSIncoming(out.packets()[0])
        sends.append(pout)

    query_scheduler = _services_browser.QueryScheduler(zc, types_, None, 0, True, delay, (0, 0), None)
    loop = asyncio.get_running_loop()

    # patch the zeroconf send so we can capture what is being sent
    with patch.object(zc, "async_send", send):
        query_scheduler.start(loop)

        original_now = loop.time()
        now_millis = original_now * 1000
        for query_count in range(_services_browser.STARTUP_QUERIES):
            now_millis += (2**query_count) * 1000
            time_changed_millis(now_millis)

        ptr_record = r.DNSPointer(
            "_hap._tcp.local.",
            const._TYPE_PTR,
            const._CLASS_IN,
            const._DNS_OTHER_TTL,
            "zoomer._hap._tcp.local.",
        )

        query_scheduler.reschedule_ptr_first_refresh(ptr_record)
        expected_when_time = ptr_record.get_expiration_time(const._EXPIRE_REFRESH_TIME_PERCENT)
        expected_expire_time = ptr_record.get_expiration_time(100)
        ptr_query = _ScheduledPTRQuery(
            ptr_record.alias,
            ptr_record.name,
            int(ptr_record.ttl),
            expected_expire_time,
            expected_when_time,
        )
        assert query_scheduler._query_heap == [ptr_query]
        assert query_scheduler._query_heap[0].cancelled is False

        # Move time forward past when the TTL is no longer
        # fresh (AKA 75% of the TTL)
        now_millis += (ptr_record.ttl * 1000) * 0.76
        time_changed_millis(now_millis)
        assert len(query_scheduler._query_heap) == 1
        new_when = query_scheduler._query_heap[0].when_millis
        assert query_scheduler._query_heap[0].cancelled is False
        assert new_when >= expected_when_time

        # Move time forward again, but not enough to expire the
        # record to make sure we try to rescue it
        now_millis += (ptr_record.ttl * 1000) * 0.11
        time_changed_millis(now_millis)
        assert len(query_scheduler._query_heap) == 1
        second_new_when = query_scheduler._query_heap[0].when_millis
        assert query_scheduler._query_heap[0].cancelled is False
        assert second_new_when >= new_when

        # Move time forward again, enough that we will no longer
        # try to rescue the record
        now_millis += (ptr_record.ttl * 1000) * 0.11
        time_changed_millis(now_millis)
        assert len(query_scheduler._query_heap) == 0

    await aiozc.async_close()


def test_service_browser_matching(zc: Zeroconf) -> None:
    """Test that the ServiceBrowser matching does not match partial names."""

    # instantiate a zeroconf instance
    # start a browser
    type_ = "_http._tcp.local."
    registration_name = f"xxxyyy.{type_}"
    not_match_type_ = "_asustor-looksgood_http._tcp.local."
    not_match_registration_name = f"xxxyyy.{not_match_type_}"
    callbacks = []

    class MyServiceListener(r.ServiceListener):
        def add_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("add", type_, name))

        def remove_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("remove", type_, name))

        def update_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("update", type_, name))

    listener = MyServiceListener()

    browser = r.ServiceBrowser(zc, type_, None, listener)

    desc = {"path": "/healthz/"}
    address_parsed = "10.7.4.2"
    address = socket.inet_aton(address_parsed)
    info = make_service_info(type_, registration_name, properties=desc, addresses=[address])
    should_not_match = make_service_info(
        not_match_type_, not_match_registration_name, properties=desc, addresses=[address]
    )

    _inject_response(
        zc,
        mock_incoming_msg(
            [
                info.dns_pointer(),
                info.dns_service(),
                info.dns_text(),
                *info.dns_addresses(),
            ]
        ),
    )
    _inject_response(
        zc,
        mock_incoming_msg(
            [
                should_not_match.dns_pointer(),
                should_not_match.dns_service(),
                should_not_match.dns_text(),
                *should_not_match.dns_addresses(),
            ]
        ),
    )
    time.sleep(0.2)
    info.port = 400
    info._dns_service_cache = None  # we are mutating the record so clear the cache

    _inject_response(
        zc,
        mock_incoming_msg([info.dns_service()]),
    )
    should_not_match.port = 400
    _inject_response(
        zc,
        mock_incoming_msg([should_not_match.dns_service()]),
    )
    time.sleep(0.2)

    assert callbacks == [
        ("add", type_, registration_name),
        ("update", type_, registration_name),
    ]
    browser.cancel()


@patch.object(_engine, "_CACHE_CLEANUP_INTERVAL", 0.01)
def test_service_browser_expire_callbacks():
    """Test that the ServiceBrowser matching does not match partial names."""
    # instantiate a zeroconf instance
    zc = Zeroconf(interfaces=["127.0.0.1"])
    # start a browser
    type_ = "_old._tcp.local."
    registration_name = f"uniquezip323.{type_}"
    callbacks = []

    class MyServiceListener(r.ServiceListener):
        def add_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("add", type_, name))

        def remove_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("remove", type_, name))

        def update_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                callbacks.append(("update", type_, name))

    listener = MyServiceListener()

    browser = r.ServiceBrowser(zc, type_, None, listener)

    desc = {"path": "/status1/"}
    address_parsed = "10.7.4.3"
    address = socket.inet_aton(address_parsed)
    info = make_service_info(
        type_,
        registration_name,
        properties=desc,
        server="newname-2.local.",
        addresses=[address],
        host_ttl=1,
        other_ttl=1,
    )

    _inject_response(
        zc,
        mock_incoming_msg(
            [
                info.dns_pointer(),
                info.dns_service(),
                info.dns_text(),
                *info.dns_addresses(),
            ]
        ),
    )
    # Force the ttl to be 1 second
    _restamp_cache(zc, current_time_millis(), 1)

    # Wait for the add callback to fire from the original inject_response.
    _wait_for(lambda: len(callbacks) >= 1)

    info.port = 400
    info._dns_service_cache = None  # we are mutating the record so clear the cache

    _inject_response(
        zc,
        mock_incoming_msg([info.dns_service()]),
    )

    _wait_for(lambda: len(callbacks) >= 2)

    assert callbacks == [
        ("add", type_, registration_name),
        ("update", type_, registration_name),
    ]

    # Re-add every cached record with `created` in the past so the
    # next reaper tick (0.01s) expires them and fires the remove
    # callback, instead of waiting the full TTL in real time.
    # Going through `_async_set_created_ttl` updates the expiration
    # heap; mutating `record.created` directly would leave the heap
    # entry pointing at the original `when` so the reaper never wakes.
    _restamp_cache(zc, current_time_millis() - 2000, 1)

    _wait_for(lambda: len(callbacks) >= 3)

    assert callbacks == [
        ("add", type_, registration_name),
        ("update", type_, registration_name),
        ("remove", type_, registration_name),
    ]
    browser.cancel()

    zc.close()


def test_scheduled_ptr_query_dunder_methods():
    query75 = _ScheduledPTRQuery("zoomy._hap._tcp.local.", "_hap._tcp.local.", 120, 120, 75)
    query80 = _ScheduledPTRQuery("zoomy._hap._tcp.local.", "_hap._tcp.local.", 120, 120, 80)
    query75_2 = _ScheduledPTRQuery("zoomy._hap._tcp.local.", "_hap._tcp.local.", 120, 140, 75)
    other = object()
    stringified = str(query75)
    assert "zoomy._hap._tcp.local." in stringified
    assert "120" in stringified
    assert "75" in stringified
    assert "ScheduledPTRQuery" in stringified

    assert query75 == query75
    assert query75 != query80
    assert query75 == query75_2
    assert query75 < query80
    assert query75 <= query80
    assert query80 > query75
    assert query80 >= query75

    assert query75 != other
    with pytest.raises(TypeError):
        assert query75 < other  # type: ignore[operator]
    with pytest.raises(TypeError):
        assert query75 <= other  # type: ignore[operator]
    with pytest.raises(TypeError):
        assert query75 > other  # type: ignore[operator]
    with pytest.raises(TypeError):
        assert query75 >= other  # type: ignore[operator]


@pytest.mark.asyncio
async def test_close_zeroconf_without_browser_before_start_up_queries(quick_timing: None) -> None:
    """Test that we stop sending startup queries if zeroconf is closed out from under the browser."""
    service_added = asyncio.Event()
    type_ = "_http._tcp.local."
    registration_name = f"xxxyyy.{type_}"

    def on_service_state_change(zeroconf, service_type, state_change, name):
        if name == registration_name and state_change is ServiceStateChange.Added:
            service_added.set()

    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_browser = aiozc.zeroconf
    zeroconf_browser.question_history = QuestionHistoryWithoutSuppression()
    await zeroconf_browser.async_wait_for_start()

    sends: list[r.DNSIncoming] = []

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT, v6_flow_scope=()):
        pout = r.DNSIncoming(out.packets()[0])
        sends.append(pout)

    assert len(zeroconf_browser.engine.protocols) == 2

    aio_zeroconf_registrar = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_registrar = aio_zeroconf_registrar.zeroconf
    await aio_zeroconf_registrar.zeroconf.async_wait_for_start()

    assert len(zeroconf_registrar.engine.protocols) == 2
    # patch the zeroconf send so we can capture what is being sent
    with patch.object(zeroconf_browser, "async_send", send):
        service_added = asyncio.Event()

        browser = AsyncServiceBrowser(zeroconf_browser, type_, [on_service_state_change])
        info = make_service_info(type_, registration_name, properties={"path": "/healthz/"})
        task = await aio_zeroconf_registrar.async_register_service(info)
        await task
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(service_added.wait(), 1)
            assert service_added.is_set()
            await aiozc.async_close()
            sends.clear()
            # Make sure the startup queries are sent
            original_now = loop.time()
            now_millis = original_now * 1000
            for query_count in range(_services_browser.STARTUP_QUERIES):
                now_millis += (2**query_count) * 1000
                time_changed_millis(now_millis)

            # We should not send any queries after close
            assert not sends
        finally:
            await aio_zeroconf_registrar.async_close()
            await browser.async_cancel()


@pytest.mark.asyncio
async def test_close_zeroconf_without_browser_after_start_up_queries(quick_timing: None) -> None:
    """Test that we stop sending rescue queries if zeroconf is closed out from under the browser."""
    service_added = asyncio.Event()

    type_ = "_http._tcp.local."
    registration_name = f"xxxyyy.{type_}"

    def on_service_state_change(zeroconf, service_type, state_change, name):
        if name == registration_name and state_change is ServiceStateChange.Added:
            service_added.set()

    aiozc = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_browser = aiozc.zeroconf
    zeroconf_browser.question_history = QuestionHistoryWithoutSuppression()
    await zeroconf_browser.async_wait_for_start()

    sends: list[r.DNSIncoming] = []

    def send(out, addr=const._MDNS_ADDR, port=const._MDNS_PORT, v6_flow_scope=()):
        pout = r.DNSIncoming(out.packets()[0])
        sends.append(pout)

    assert len(zeroconf_browser.engine.protocols) == 2

    aio_zeroconf_registrar = AsyncZeroconf(interfaces=["127.0.0.1"])
    zeroconf_registrar = aio_zeroconf_registrar.zeroconf
    await aio_zeroconf_registrar.zeroconf.async_wait_for_start()

    assert len(zeroconf_registrar.engine.protocols) == 2
    # patch the zeroconf send so we can capture what is being sent
    with patch.object(zeroconf_browser, "async_send", send):
        service_added = asyncio.Event()
        browser = AsyncServiceBrowser(zeroconf_browser, type_, [on_service_state_change])
        expected_ttl = const._DNS_OTHER_TTL
        info = make_service_info(type_, registration_name, properties={"path": "/healthz/"})
        task = await aio_zeroconf_registrar.async_register_service(info)
        await task
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(service_added.wait(), 1)
            assert service_added.is_set()
            sends.clear()
            # Make sure the startup queries are sent
            original_now = loop.time()
            now_millis = original_now * 1000
            for query_count in range(_services_browser.STARTUP_QUERIES):
                now_millis += (2**query_count) * 1000
                time_changed_millis(now_millis)

            # We should not send any queries after close
            assert sends

            await aiozc.async_close()
            sends.clear()

            now_millis = original_now * 1000
            # Move time forward past when the TTL is no longer
            # fresh (AKA 75% of the TTL)
            now_millis += (expected_ttl * 1000) * 0.80
            time_changed_millis(now_millis)

            # We should not send the query after close
            assert not sends
        finally:
            await aio_zeroconf_registrar.async_close()
            await browser.async_cancel()


def test_service_browser_aaaa_scope_variant_does_not_trigger_update(zc: Zeroconf) -> None:
    """A cached AAAA arriving again under another scope fires no Updated."""
    type_ = "_hap._tcp.local."
    registration_name = f"xxxyyy.{type_}"
    updates: list[str] = []
    service_added = Event()

    class MyServiceListener(r.ServiceListener):
        def add_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                service_added.set()

        def remove_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            pass

        def update_service(self, zc, type_, name) -> None:  # type: ignore[no-untyped-def]
            if name == registration_name:
                updates.append(name)

    browser = r.ServiceBrowser(zc, type_, None, MyServiceListener())
    try:
        info = make_service_info(type_, registration_name, addresses=[socket.inet_aton("10.7.4.2")])
        _inject_response(zc, mock_incoming_msg([info.dns_pointer(), info.dns_service(), info.dns_text()]))
        assert service_added.wait(timeout=5)

        assert info.server is not None
        packet = aaaa_response_packet(info.server)
        _inject_response(zc, r.DNSIncoming(packet, ("fe80::2", 5353), 31))
        assert _wait_for(lambda: len(updates) == 1)
        _inject_response(zc, r.DNSIncoming(packet, ("::ffff:10.7.4.3", 5353), 0))
        _inject_response(zc, r.DNSIncoming(packet, ("fe80::2", 5353), 15))
        time.sleep(0.2)
        assert updates == [registration_name]
    finally:
        browser.cancel()


async def _start_browser(
    aiozc: AsyncZeroconf, type_: str | list[str]
) -> tuple[Zeroconf, AsyncServiceBrowser, list[tuple[str, str, ServiceStateChange]]]:
    """Start a browser for one or more types that records (service_type, name, state_change) events."""
    zc = aiozc.zeroconf
    await zc.async_wait_for_start()
    events: list[tuple[str, str, ServiceStateChange]] = []

    def on_change(zeroconf, service_type, name, state_change):
        events.append((service_type, name, state_change))

    return zc, AsyncServiceBrowser(zc, type_, handlers=[on_change]), events


def _flood_ptrs(zc: Zeroconf, type_: str, count: int) -> None:
    """Feed ``count`` distinct long-lived PTRs for ``type_`` through the record manager."""
    out = r.DNSOutgoing(const._FLAGS_QR_RESPONSE)
    for i in range(count):
        out.add_answer_at_time(
            r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 2_000_000_000, f"i{i:06d}.{type_}"), 0
        )
    for packet in out.packets():
        zc.record_manager.async_updates_from_response(r.DNSIncoming(packet))


@pytest.mark.asyncio
async def test_browser_cancels_refresh_for_records_evicted_by_cache_cap(aiozc: AsyncZeroconf) -> None:
    """PTRs evicted by the cache size cap are reported removed and leave the query scheduler."""
    type_ = "_http._tcp.local."
    zc, browser, events = await _start_browser(aiozc, type_)
    overflow = 100
    _flood_ptrs(zc, type_, const._MAX_CACHE_RECORDS + overflow)
    await asyncio.sleep(0)

    scheduler = browser.query_scheduler
    assert len(scheduler._next_scheduled_for_alias) <= const._MAX_CACHE_RECORDS
    assert f"i000000.{type_}" not in scheduler._next_scheduled_for_alias
    assert sum(state is ServiceStateChange.Removed for _, _, state in events) >= overflow
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_query_scheduler_heap_drops_cancelled_entries(aiozc: AsyncZeroconf) -> None:
    """Rescheduling one alias many times keeps the query heap bounded."""
    zc = aiozc.zeroconf
    await zc.async_wait_for_start()
    type_ = "_http._tcp.local."
    scheduler = _http_scheduler(zc)
    now = current_time_millis()
    for i in range(1000):
        pointer = r.DNSPointer(
            type_, const._TYPE_PTR, const._CLASS_IN, 2000 + i * 14, f"x.{type_}", created=now
        )
        scheduler.reschedule_ptr_first_refresh(pointer)
        if i % 2:
            scheduler.cancel_ptr_refresh(pointer)

    assert len(scheduler._query_heap) < 300
    live = [query for query in scheduler._query_heap if not query.cancelled]
    assert live == list(scheduler._next_scheduled_for_alias.values())


@pytest.mark.asyncio
async def test_query_scheduler_heap_compacts_on_cancel(aiozc: AsyncZeroconf) -> None:
    """Cancelling many refreshes compacts the query heap without a later push."""
    zc = aiozc.zeroconf
    await zc.async_wait_for_start()
    type_ = "_http._tcp.local."
    scheduler = _http_scheduler(zc)
    pointers = [
        r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, f"x{i}.{type_}") for i in range(1000)
    ]
    for pointer in pointers:
        scheduler.reschedule_ptr_first_refresh(pointer)
    for pointer in pointers:
        scheduler.cancel_ptr_refresh(pointer)

    assert len(scheduler._query_heap) <= 100
    assert scheduler._next_scheduled_for_alias == {}


@pytest.mark.asyncio
async def test_browser_reports_removed_for_ptr_added_and_evicted_in_one_response(
    aiozc: AsyncZeroconf,
) -> None:
    """A PTR added and evicted by the same response ends with a Removed event."""
    type_ = "_http._tcp.local."
    zc, browser, events = await _start_browser(aiozc, type_)
    _flood_ptrs(zc, "_other._tcp.local.", const._MAX_CACHE_RECORDS)
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg(
            [
                r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 1200, f"a.{type_}"),
                r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 1300, f"b.{type_}"),
            ]
        )
    )
    await asyncio.sleep(0)

    assert [state for _, name, state in events if name == f"a.{type_}"][-1] is ServiceStateChange.Removed
    assert f"a.{type_}" not in browser.query_scheduler._next_scheduled_for_alias
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_query_scheduler_keys_aliases_case_insensitively(aiozc: AsyncZeroconf) -> None:
    """Case variants of one PTR alias share a single scheduler entry."""
    zc = aiozc.zeroconf
    await zc.async_wait_for_start()
    type_ = "_http._tcp.local."
    scheduler = _http_scheduler(zc)
    now = current_time_millis()
    for i, alias in enumerate((f"x.{type_}", f"X.{type_}", f"x.{type_.upper()}")):
        scheduler.reschedule_ptr_first_refresh(
            r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 2000 + i * 100, alias, created=now)
        )
    assert len(scheduler._next_scheduled_for_alias) == 1

    scheduler.cancel_ptr_refresh(r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 0, f"X.{type_}"))
    assert scheduler._next_scheduled_for_alias == {}


@pytest.mark.asyncio
async def test_browser_matches_ptr_owner_names_case_insensitively(aiozc: AsyncZeroconf) -> None:
    """A PTR whose owner name differs only in case is matched, removed and unscheduled."""
    type_ = "_http._tcp.local."
    alias = f"x.{type_}"
    zc, browser, events = await _start_browser(aiozc, type_)
    upper = "_HTTP._TCP.local."
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(upper, const._TYPE_PTR, const._CLASS_IN, 4500, alias)])
    )
    await asyncio.sleep(0)
    assert events == [(type_, alias, ServiceStateChange.Added)]
    assert alias in browser.query_scheduler._next_scheduled_for_alias

    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(upper, const._TYPE_PTR, const._CLASS_IN, 0, alias)])
    )
    await asyncio.sleep(0)
    assert events[-1] == (type_, alias, ServiceStateChange.Removed)
    assert browser.query_scheduler._next_scheduled_for_alias == {}
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_keeps_service_when_only_subtype_ptr_goes_away(aiozc: AsyncZeroconf) -> None:
    """Removing a subtype PTR keeps the service while its base PTR is still cached."""
    type_ = "_http._tcp.local."
    subtype = f"_printer._sub.{type_}"
    alias = f"x.{type_}"
    zc, browser, events = await _start_browser(aiozc, type_)
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg(
            [
                r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
                r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
            ]
        )
    )
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias)])
    )
    await asyncio.sleep(0)
    assert (type_, alias, ServiceStateChange.Removed) not in events
    assert alias in browser.query_scheduler._next_scheduled_for_alias

    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 0, alias)])
    )
    await asyncio.sleep(0)
    assert events[-1] == (type_, alias, ServiceStateChange.Removed)
    assert browser.query_scheduler._next_scheduled_for_alias == {}
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_callbacks_keep_mixed_case_type_spelling(aiozc: AsyncZeroconf) -> None:
    """A browser created with a mixed-case type reports events under that spelling."""
    type_ = "_Http._tcp.local."
    alias = "x._http._tcp.local."
    zc, browser, events = await _start_browser(aiozc, type_)
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer("_http._tcp.local.", const._TYPE_PTR, const._CLASS_IN, 4500, alias)])
    )
    await asyncio.sleep(0)
    assert events == [(type_, alias, ServiceStateChange.Added)]
    await browser.async_cancel()


@pytest.mark.asyncio
@pytest.mark.parametrize("subtype_first", [False, True])
async def test_browser_base_and_subtype_goodbyes_in_one_response_cancel_refresh(
    aiozc: AsyncZeroconf, subtype_first: bool
) -> None:
    """Goodbyes for a base PTR and its subtype PTR in one response leave no refresh scheduled."""
    type_ = "_http._tcp.local."
    subtype = f"_printer._sub.{type_}"
    alias = f"x.{type_}"
    zc, browser, events = await _start_browser(aiozc, type_)
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg(
            [
                r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
                r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
            ]
        )
    )
    goodbyes = [
        r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 0, alias),
        r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias),
    ]
    if subtype_first:
        goodbyes.reverse()
    zc.record_manager.async_updates_from_response(mock_incoming_msg(goodbyes))
    await asyncio.sleep(0)
    assert events[-1] == (type_, alias, ServiceStateChange.Removed)
    assert browser.query_scheduler._next_scheduled_for_alias == {}
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_moves_subtype_refresh_onto_surviving_base_ptr(aiozc: AsyncZeroconf) -> None:
    """A refresh scheduled from a removed subtype PTR moves onto the still-cached base PTR."""
    type_ = "_http._tcp.local."
    subtype = f"_printer._sub.{type_}"
    alias = f"x.{type_}"
    zc, browser, _ = await _start_browser(aiozc, type_)
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias)])
    )
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 9000, alias)])
    )
    assert browser.query_scheduler._next_scheduled_for_alias[alias].name == subtype

    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias)])
    )
    assert browser.query_scheduler._next_scheduled_for_alias[alias].name == type_
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_watching_type_and_subtype_keeps_base_refresh(aiozc: AsyncZeroconf) -> None:
    """Removing a subtype PTR reports Removed for the subtype only and keeps the base refresh."""
    type_ = "_http._tcp.local."
    subtype = f"_printer._sub.{type_}"
    alias = f"x.{type_}"
    zc, browser, events = await _start_browser(aiozc, [type_, subtype])
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg(
            [
                r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
                r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
            ]
        )
    )
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias)])
    )
    await asyncio.sleep(0)
    assert (subtype, alias, ServiceStateChange.Removed) in events
    assert (type_, alias, ServiceStateChange.Removed) not in events
    assert browser.query_scheduler._next_scheduled_for_alias[alias].name == type_
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_restores_base_refresh_when_subtype_expires(aiozc: AsyncZeroconf) -> None:
    """A subtype PTR expiring after its refresh ran out schedules a refresh for the cached base PTR."""
    type_ = "_http._tcp.local."
    subtype = f"_printer._sub.{type_}"
    alias = f"x.{type_}"
    zc, browser, events = await _start_browser(aiozc, type_)
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg(
            [
                r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
                r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
            ]
        )
    )
    browser.query_scheduler.cancel_ptr_refresh(
        r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias)
    )
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias)])
    )
    await asyncio.sleep(0)
    assert (type_, alias, ServiceStateChange.Removed) not in events
    assert browser.query_scheduler._next_scheduled_for_alias[alias].name == type_
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_base_added_with_subtype_goodbye_keeps_refresh(aiozc: AsyncZeroconf) -> None:
    """A response adding the base PTR and saying goodbye to the subtype PTR keeps the base refreshed."""
    type_ = "_http._tcp.local."
    subtype = f"_printer._sub.{type_}"
    alias = f"x.{type_}"
    zc, browser, events = await _start_browser(aiozc, type_)
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 4500, alias)])
    )
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg(
            [
                r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
                r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias),
            ]
        )
    )
    await asyncio.sleep(0)
    assert (type_, alias, ServiceStateChange.Removed) not in events
    assert browser.query_scheduler._next_scheduled_for_alias[alias].name == type_
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_resolves_subtype_removals_when_subclass_skips_complete(aiozc: AsyncZeroconf) -> None:
    """Subtype removals left by an async_update_records_complete override are resolved on the next batch."""
    type_ = "_http._tcp.local."
    subtype = f"_printer._sub.{type_}"
    alias = f"x.{type_}"
    zc = aiozc.zeroconf
    await zc.async_wait_for_start()

    class _NoCompleteBrowser(AsyncServiceBrowser):
        def async_update_records_complete(self) -> None:
            """Skip the base completion step."""

    browser = _NoCompleteBrowser(zc, type_, handlers=[lambda **kwargs: None])
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg(
            [
                r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
                r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 4500, alias),
            ]
        )
    )
    browser.query_scheduler.cancel_ptr_refresh(
        r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias)
    )
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSPointer(subtype, const._TYPE_PTR, const._CLASS_IN, 0, alias)])
    )
    assert alias not in browser.query_scheduler._next_scheduled_for_alias

    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSText(f"other.{type_}", const._TYPE_TXT, const._CLASS_IN, 4500, b"")])
    )
    assert browser.query_scheduler._next_scheduled_for_alias[alias].name == type_
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_reports_cached_ptr_with_differently_cased_owner(aiozc: AsyncZeroconf) -> None:
    """A browser started after a case-variant PTR was cached reports it as it would a live one."""
    type_ = "_http._tcp.local."
    alias = f"x.{type_}"
    aiozc.zeroconf.cache.async_add_records(
        [r.DNSPointer("_HTTP._TCP.local.", const._TYPE_PTR, const._CLASS_IN, 4500, alias)]
    )
    _, browser, events = await _start_browser(aiozc, type_)
    await asyncio.sleep(0)
    assert events == [(type_, alias, ServiceStateChange.Added)]
    assert alias in browser.query_scheduler._next_scheduled_for_alias
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_drops_refresh_when_response_says_goodbye_and_resends_ptr(aiozc: AsyncZeroconf) -> None:
    """A goodbye wins over a live copy of the same PTR in one response, in the cache and the scheduler."""
    type_ = "_http._tcp.local."
    alias = f"x.{type_}"
    zc, browser, events = await _start_browser(aiozc, type_)
    ptr = r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias)
    zc.record_manager.async_updates_from_response(mock_incoming_msg([ptr]))
    goodbye = r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 0, alias)
    fresh = r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, alias)
    zc.record_manager.async_updates_from_response(mock_incoming_msg([goodbye, fresh]))
    await asyncio.sleep(0)

    assert zc.cache.current_entry_with_name_and_alias(type_, alias) is None
    assert alias not in browser.query_scheduler._next_scheduled_for_alias
    assert events == [(type_, alias, ServiceStateChange.Added), (type_, alias, ServiceStateChange.Removed)]
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_async_browser_fires_each_event_once_when_a_handler_raises(aiozc: AsyncZeroconf) -> None:
    """Events fired before a handler raised are not refired, and unfired ones are still delivered."""
    type_ = "_http._tcp.local."
    zc, browser, events = await _start_browser(aiozc, type_)

    def raise_on_second(**_: object) -> None:
        if len(events) == 2:
            raise RuntimeError

    browser.service_state_changed.register_handler(raise_on_second)
    ptrs = [r.DNSPointer(type_, const._TYPE_PTR, const._CLASS_IN, 4500, f"{n}.{type_}") for n in "abcd"]
    with pytest.raises(RuntimeError):
        zc.record_manager.async_updates_from_response(mock_incoming_msg(ptrs[:3]))
    zc.record_manager.async_updates_from_response(mock_incoming_msg(ptrs[3:]))

    assert [event[1] for event in events] == [f"{n}.{type_}" for n in "abcd"]
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_updates_match_record_names_case_insensitively(aiozc: AsyncZeroconf) -> None:
    """A TXT record whose instance name differs only in case still fires Updated."""
    type_ = "_http._tcp.local."
    zc, browser, events = await _start_browser(aiozc, type_)
    name = "X._HTTP._TCP.local."
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg([r.DNSText(name, const._TYPE_TXT, const._CLASS_IN, 4500, b"\x03a=b")])
    )
    await asyncio.sleep(0)
    assert events == [(type_, name, ServiceStateChange.Updated)]
    await browser.async_cancel()


@pytest.mark.asyncio
async def test_browser_address_updates_keep_mixed_case_type_spelling(aiozc: AsyncZeroconf) -> None:
    """An address update reaches a service through its SRV and reports the browser's type spelling."""
    type_ = "_Http._tcp.local."
    name = "x._http._tcp.local."
    zc, browser, events = await _start_browser(aiozc, type_)
    zc.cache.async_add_records(
        [r.DNSService(name, const._TYPE_SRV, const._CLASS_IN, 120, 0, 0, 80, "host.local.")]
    )
    zc.record_manager.async_updates_from_response(
        mock_incoming_msg(
            [r.DNSAddress("host.local.", const._TYPE_A, const._CLASS_IN, 120, socket.inet_aton("10.0.0.1"))]
        )
    )
    await asyncio.sleep(0)
    assert events == [(type_, name, ServiceStateChange.Updated)]
    await browser.async_cancel()


def _http_scheduler(zc: Zeroconf, delay: int = const._BROWSER_TIME) -> _services_browser.QueryScheduler:
    """Return a QueryScheduler for _http._tcp.local. with no startup delay."""
    return _services_browser.QueryScheduler(zc, {"_http._tcp.local."}, None, 0, True, delay, (0, 0), None)


def _http_ptr(alias: str, ttl: int, created: float | None = None) -> r.DNSPointer:
    return r.DNSPointer("_http._tcp.local.", const._TYPE_PTR, const._CLASS_IN, ttl, alias, created=created)


def _ready_handles(loop: asyncio.AbstractEventLoop) -> list[asyncio.TimerHandle]:
    """Return the live timer handles that run a QueryScheduler's ready queries."""
    return [
        handle
        for handle in loop._scheduled  # type: ignore[attr-defined]
        if not handle.cancelled() and getattr(handle._callback, "__name__", "") == "_process_ready_types"
    ]


def _ready_runs(loop: asyncio.AbstractEventLoop) -> list[float]:
    """Return when each live QueryScheduler ready run is armed for."""
    return [handle.when() for handle in _ready_handles(loop)]


def _finish_startup(
    query_scheduler: _services_browser.QueryScheduler, loop: asyncio.AbstractEventLoop
) -> None:
    """Run the startup queries, then cancel the ready run they arm so the test drives it."""
    for _ in range(_services_browser.STARTUP_QUERIES):
        query_scheduler._process_startup_queries()
    for handle in _ready_handles(loop):
        handle.cancel()


@pytest.mark.asyncio
async def test_query_scheduler_advances_timer_for_earlier_refresh(aiozc: AsyncZeroconf) -> None:
    """An earlier refresh moves the armed run up, but no closer than the query spacing."""
    delay = const._BROWSER_TIME
    zc = aiozc.zeroconf
    await zc.async_wait_for_start()
    query_scheduler = _http_scheduler(zc, delay)
    loop = asyncio.get_running_loop()

    with patch.object(zc, "async_send"):
        query_scheduler.start(loop)
        query_scheduler.reschedule_ptr_first_refresh(_http_ptr("startup._http._tcp.local.", 120))
        assert _ready_runs(loop) == []

        _finish_startup(query_scheduler, loop)
        query_scheduler.cancel_ptr_refresh(_http_ptr("startup._http._tcp.local.", 0))
        long_ptr = _http_ptr("long._http._tcp.local.", 9000)
        query_scheduler.reschedule_ptr_first_refresh(long_ptr)
        now_millis = current_time_millis()
        query_scheduler._process_ready_types()
        long_when = long_ptr.get_expiration_time(const._EXPIRE_REFRESH_TIME_PERCENT)
        assert _ready_runs(loop) == [pytest.approx(millis_to_seconds(long_when))]

        short_ptr = _http_ptr("short._http._tcp.local.", 4500)
        query_scheduler.reschedule_ptr_first_refresh(short_ptr)
        short_when = short_ptr.get_expiration_time(const._EXPIRE_REFRESH_TIME_PERCENT)
        assert _ready_runs(loop) == [pytest.approx(millis_to_seconds(short_when))]

        earliest = [pytest.approx(millis_to_seconds(now_millis + delay), abs=0.1)]
        query_scheduler.reschedule_ptr_first_refresh(_http_ptr("now._http._tcp.local.", 1))
        assert _ready_runs(loop) == earliest
        query_scheduler.reschedule_ptr_first_refresh(_http_ptr("now2._http._tcp.local.", 1))
        assert _ready_runs(loop) == earliest
        query_scheduler.stop()
        assert _ready_runs(loop) == []


@pytest.mark.asyncio
async def test_query_scheduler_arms_timer_for_rescue_before_long_refresh(aiozc: AsyncZeroconf) -> None:
    """A rescue query pushed while running is armed even when a later refresh heads the heap."""
    zc = aiozc.zeroconf
    await zc.async_wait_for_start()
    query_scheduler = _http_scheduler(zc)
    loop = asyncio.get_running_loop()

    with patch.object(zc, "async_send"):
        query_scheduler.start(loop)
        _finish_startup(query_scheduler, loop)
        now_millis = current_time_millis()
        # Refresh already due with 24s of the 120s TTL left: the rescue lands 12s from now.
        query_scheduler.reschedule_ptr_first_refresh(
            _http_ptr("short._http._tcp.local.", 120, created=now_millis - 96_000)
        )
        query_scheduler.reschedule_ptr_first_refresh(_http_ptr("long._http._tcp.local.", 9000))
        query_scheduler._process_ready_types()
        rescue_seconds = millis_to_seconds(now_millis + 12_000)
        assert _ready_runs(loop) == [pytest.approx(rescue_seconds, abs=0.1)]
        query_scheduler.stop()


@pytest.mark.asyncio
async def test_browser_updates_when_flushed_srv_returns_before_cleanup(aiozc: AsyncZeroconf) -> None:
    """An SRV flushed by a cache-flush answer and answered again before cleanup fires Updated."""
    type_ = "_http._tcp.local."
    name = f"speaker.{type_}"
    zc, browser, events = await _start_browser(aiozc, type_)
    base = current_time_millis()

    updated = [(type_, name, ServiceStateChange.Updated)]
    for offset_millis, target, expected in (
        (0, "a.local.", updated),
        (20_000, "b.local.", updated),
        # a was flushed at 20s and expired a second later, but is not purged yet.
        (25_000, "a.local.", updated),
        # b is still inside its one-second flush window, so it has not changed.
        (25_500, "b.local.", []),
        (26_000, "a.local.", []),
    ):
        srv = r.DNSService(
            name, const._TYPE_SRV, const._CLASS_IN | const._CLASS_UNIQUE, 120, 0, 0, 80, target
        )
        zc.record_manager.async_updates_from_response(mock_incoming_msg([srv], now=base + offset_millis))
        await asyncio.sleep(0)
        assert events == expected, (offset_millis, target)
        events.clear()
    await browser.async_cancel()
