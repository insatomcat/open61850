# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""What the MMS client says when the server, or the path to it, fails; and what it does together or at the end."""

from __future__ import annotations

import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator

import pytest
from conftest import DATA_DIR

from open61850.data import BoolData
from open61850.mms import (
    MmsClient,
    MmsConnectionError,
    MmsProtocolError,
    MmsTimeout,
    ObjectName,
    discover,
    pdu,
    rcb,
    transport,
)
from open61850.mms.__main__ import main, parse_server
from open61850.server import IedModel, MmsServer

SCD = DATA_DIR / "goose_sv.scd.xml"
PROT = "IED01_Protection"


@pytest.fixture
def server() -> Iterator[MmsServer]:
    with MmsServer(IedModel.from_scl(SCD), "127.0.0.1", 0) as srv:
        srv.start()
        yield srv


@pytest.fixture
def client(server: MmsServer) -> Iterator[MmsClient]:
    with MmsClient.connect("127.0.0.1", server.port, timeout=3) as c:
        yield c


def test_a_reset_during_the_association_is_a_connection_error() -> None:
    """A bare ConnectionResetError came out: a caller that catches MmsError did not see it."""
    listener = socket.create_server(("127.0.0.1", 0))

    def reset() -> None:
        sock, _ = listener.accept()
        transport.recv_tpkt(sock)
        transport.send_tpkt(sock, bytes.fromhex("0bd00000000100c0010a"))
        sock.recv(4)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()  # a RST

    thread = threading.Thread(target=reset, daemon=True)
    thread.start()
    with listener, pytest.raises(MmsConnectionError):
        MmsClient.connect("127.0.0.1", listener.getsockname()[1], timeout=3)
    thread.join(5)


@pytest.mark.parametrize("ask", [
    lambda c: c.read(ObjectName("X", "LD0")),
    lambda c: c.write(ObjectName("X", "LD0"), BoolData(True)),
    lambda c: c.get_name_list(0, "LD0"),
    lambda c: c.get_type(ObjectName("X", "LD0")),
    lambda c: c.get_data_set_members(ObjectName("X$Y", "LD0")),
])
def test_a_response_that_does_not_decode_is_a_protocol_error(client: MmsClient, monkeypatch: pytest.MonkeyPatch,
                                                              ask: Callable[[MmsClient], object]) -> None:
    def request(service: bytes, **_kwargs: object) -> pdu.ConfirmedResponse:
        from open61850 import ber

        return pdu.ConfirmedResponse(1, ber.tag_number(ber.decode_tlv(service).tag), b"\xa1\x05\x30")

    monkeypatch.setattr(client, "request", request)
    with pytest.raises(MmsProtocolError):
        ask(client)


def test_the_client_socket_notices_a_vanished_server(client: MmsClient) -> None:
    sock = client._conn._sock
    assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
    assert sock.gettimeout() is None  # recv waits as long as it takes


def test_a_send_that_fails_ends_the_association(client: MmsClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Part of the request may have gone: the next one would be read as its end."""
    def send(_data: bytes) -> None:
        raise BlockingIOError("no progress")

    monkeypatch.setattr(client._conn, "send", send)
    with pytest.raises(MmsConnectionError, match="send failed"):
        client.read(f"{PROT}/PTRC1.Tr.general[ST]")
    assert not client.is_connected


def test_conclude(server: MmsServer) -> None:
    client = MmsClient.connect("127.0.0.1", server.port)
    assert client.conclude()
    assert not client.is_connected
    client.conclude(0.1)  # again: nothing to do, no error


def test_discover_does_not_return_part_of_a_model(client: MmsClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """The association lost on the last logical device gave a model without its types, as if the server had none."""
    get_type = client.get_type

    def lost(name: ObjectName) -> object:
        client.close()
        return get_type(name)

    monkeypatch.setattr(client, "get_type", lost)
    with pytest.raises(MmsConnectionError):
        discover(client, [PROT], types=True)


def test_discover_raises_a_timeout(client: MmsClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def late(_name: ObjectName) -> object:
        raise MmsTimeout("no response")

    monkeypatch.setattr(client, "get_type", late)
    with pytest.raises(MmsTimeout):
        discover(client, types=True)


def test_discover_keeps_as_many_requests_in_flight_as_agreed(client: MmsClient, monkeypatch: pytest.MonkeyPatch) -> None:
    assert client.association is not None and client.association.max_outstanding_calling == 5
    lock, now, most = threading.Lock(), [0], [0]
    get_type = client.get_type

    def counted(name: ObjectName) -> object:
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        time.sleep(0.05)
        try:
            return get_type(name)
        finally:
            with lock:
                now[0] -= 1

    monkeypatch.setattr(client, "get_type", counted)
    model = discover(client, types=True)
    assert all(node.type is not None for node in model.logical_nodes())
    assert 1 < most[0] <= 5


def test_a_block_that_does_not_exist_is_not_free(client: MmsClient) -> None:
    missing = ObjectName("LLN0$BR$brcbGone01", PROT)
    status = rcb.read_status(client, missing)
    assert not status.free and not status.available_to("127.0.0.1") and "unknown" in status.describe()
    assert rcb.find_free(client, [missing]) is None


def test_a_failed_enable_releases_the_block(client: MmsClient, server: MmsServer) -> None:
    server.write_hooks.insert(0, lambda _c, name, _v: 3 if name.item.endswith("$OptFlds") else None)
    block = ObjectName("LLN0$BR$brcbTrip01", PROT)
    with pytest.raises(rcb.RcbError):
        rcb.enable(client, block)
    assert rcb.read_status(client, block).free


@pytest.mark.parametrize("text, expected", [
    ("192.0.2.1", ("192.0.2.1", 102)), ("ied:10102", ("ied", 10102)), ("[::1]:10102", ("::1", 10102)),
    ("[::1]", ("::1", 102)), ("2001:db8::1", ("2001:db8::1", 102)),
])
def test_server_addresses(text: str, expected: tuple[str, int]) -> None:
    assert parse_server(text) == expected


def test_subscribe_fails_when_the_association_is_lost(server: MmsServer, monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    """It printed nothing more and exited with 0."""
    block = f"{PROT}/LLN0$BR$brcbTrip01"
    monkeypatch.setattr("sys.argv", ["open61850-mms", f"127.0.0.1:{server.port}", "subscribe", block])
    threading.Timer(1.0, server.stop).start()
    assert main() == 1
    assert "error:" in capsys.readouterr().err
