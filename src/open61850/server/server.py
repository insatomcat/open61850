# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""An IEC 61850 MMS server over TCP.

::

    model = IedModel.from_scl("IED01.cid")
    with MmsServer(model, port=102) as server:
        server.start()
        model.set("IED01LD0/MMXU1.TotW.mag.f[MX]", 1500.0)   # clients read it; reports follow

One thread accepts connections, one thread serves each: COTP, the
association (limits: the smaller of the client's and the server's), then
confirmed requests in order: GetNameList (with continueAfter), Identify,
Read (variables or a data set), Write, GetVariableAccessAttributes,
GetNamedVariableListAttributes, Conclude. Anything else gets a Reject.
Reports, controls and setting groups work through engines attached by
:meth:`MmsServer.start` (:attr:`MmsServer.reports`, :attr:`~MmsServer.controls`,
:attr:`~MmsServer.setting_groups`, the last when the model has an SGCB).

What a connection sends goes through its own queue and writer thread, so
that a client which stops reading never holds up the model, the reports of
other clients or the requests: it is dropped once a PDU has waited
``send_timeout`` seconds to go out or its queue passes ``send_queue_bytes``. A
peer that vanished without closing (host down, cable) is noticed by TCP
keepalive and TCP_USER_TIMEOUT within about ``keepalive`` seconds, and its
reservations are released like those of a client that closed.
"""

from __future__ import annotations

import bisect
import collections
import errno
import socket
import threading
import time
from collections.abc import Callable
from typing import Optional, Union

from .. import __version__, ber
from ..data import IECData
from ..mms import pdu
from ..mms.errors import MmsProtocolError
from ..mms.pdu import ObjectName
from ..mms.transport import IsoConnection, TransportError, watch_peer
from . import protocol
from .control import ControlEngine
from .model import IedModel
from .reporting import BUFFER_BYTES, ReportEngine
from .settings import SettingGroupEngine

__all__ = ["MmsServer", "ServerConnection", "ERROR_DEFINITION", "ERROR_ACCESS"]

# MMS error classes and codes used in confirmed-ErrorPDUs
ERROR_DEFINITION = 2  # object-undefined = 1
ERROR_ACCESS = 7  # object-non-existent = 2
ERROR_SERVICE = 4  # other = 0: a response larger than the PDU agreed
_OBJECT_UNDEFINED = 1
_ENVELOPE = 1024  # session and presentation octets around an MMS PDU, with room to spare
_BEFORE_ASSOCIATION = 1 << 16  # the largest TSDU before the association (a request is a few hundred octets)

WriteHook = Callable[["ServerConnection", ObjectName, IECData], Optional[Union[int, bool]]]


class ServerConnection:
    """One associated client."""

    def __init__(self, server: MmsServer, iso: IsoConnection, peer: tuple) -> None:
        self.server = server
        self.iso = iso
        self.peer = peer
        self.mms_context = pdu.MMS_PRESENTATION_CONTEXT
        self.pdu_size = server.max_pdu_size
        self.closed = threading.Event()
        self._queue: collections.deque[tuple[float, bytes]] = collections.deque()  # (queued at, data)
        self._queued = 0  # bytes
        self._sending: Optional[float] = None  # when the PDU being sent was queued
        self._ready = threading.Condition()
        # Run once the response to the current request has gone (a CommandTermination follows its write).
        self.after_response: list[Callable[[], None]] = []
        # The names of the GetNameList being paged through: (object class, domain) and the list.
        self._names: Optional[tuple[tuple[int, Optional[str]], list[str]]] = None

    @property
    def address(self) -> str:
        """The client's address; an IPv4 one as such on a server that listens on IPv6 (``::ffff:192.0.2.1``)."""
        address = str(self.peer[0]) if self.peer else ""
        return address[7:] if address.startswith("::ffff:") and "." in address else address

    def send(self, mms_pdu: bytes) -> None:
        """Queue a PDU for the writer thread; never waits for the peer."""
        data = pdu.wrap(mms_pdu, self.mms_context)
        now = time.monotonic()
        with self._ready:
            if self.closed.is_set():
                return
            oldest = self._sending if self._sending is not None else self._queue[0][0] if self._queue else now
            behind = now - oldest > self.server.send_timeout or self._queued + len(data) > self.server.send_queue_bytes
            if not behind:
                self._queue.append((now, data))
                self._queued += len(data)
                self._ready.notify_all()
        if behind:
            self.close()

    def drain(self, timeout: float) -> bool:
        """Wait until what was queued has gone, up to ``timeout`` s; False when it has not (or the connection closed)."""
        with self._ready:
            return self._ready.wait_for(
                lambda: self.closed.is_set() or (not self._queue and self._sending is None), timeout
            ) and not self.closed.is_set()

    def close(self) -> None:
        self.closed.set()
        with self._ready:
            self._queue.clear()
            self._queued = 0
            self._ready.notify_all()
        self.iso.close()

    def _write_loop(self) -> None:
        try:
            while True:
                with self._ready:
                    while not self._queue and not self.closed.is_set():
                        self._ready.wait()
                    if self.closed.is_set():
                        return
                    self._sending, data = self._queue.popleft()
                    self._queued -= len(data)
                self.iso.send(data)
                with self._ready:
                    self._sending = None
                    self._ready.notify_all()  # drain() waits for the queue to have gone
        except OSError:  # send timeout, reset
            self.close()

    # --- serving ---------------------------------------------------------------

    def serve(self) -> None:
        try:
            request = protocol.decode_association_request(self._recv_or_raise())
            accept, self.pdu_size = protocol.association_accept(
                request, max_pdu_size=self.server.max_pdu_size, max_outstanding=self.server.max_outstanding,
                nesting_level=self.server.nesting_level,
            )
            self.mms_context = request.mms_context
            self.iso.send(accept)
            self.iso.settimeout(None)  # associated: requests may come at any pace
            self.iso.max_tsdu = self.pdu_size + _ENVELOPE
            threading.Thread(target=self._write_loop, name=f"mms-{self.address}-tx", daemon=True).start()
            while not self.closed.is_set():
                user_data = self.iso.recv()
                if user_data is None:
                    break
                if not self._handle(pdu.unwrap(user_data)):
                    # A conclude: its response is queued, and close() would drop it. It goes first.
                    self.drain(self.server.send_timeout)
                    break
        except (TransportError, MmsProtocolError, OSError):
            pass
        finally:
            self.close()
            self.server._forget(self)

    def _recv_or_raise(self) -> bytes:
        data = self.iso.recv()
        if data is None:
            raise TransportError("closed before the association")
        return data

    def _handle(self, mms_pdu: bytes) -> bool:
        """Answer one PDU; False when the association ends."""
        try:
            request = protocol.decode_request(mms_pdu)
        except MmsProtocolError:
            self.send(protocol.reject(None, reason=0, code=1))  # confirmed-requestPDU unrecognized
            return True
        if request == "conclude":
            self.send(protocol.conclude_response())
            return False
        assert isinstance(request, protocol.ConfirmedRequest)
        try:
            response = self._service(request)
        except (MmsProtocolError, ber.BerError, KeyError, ValueError, IndexError, OverflowError, RecursionError):
            response = protocol.reject(request.invoke_id, reason=1, code=5)  # invalid-argument
            self.after_response.clear()
        if len(response) > self.pdu_size:  # as libiec61850 answers: the client reads less at a time
            response = protocol.confirmed_error(request.invoke_id, ERROR_SERVICE, 0)
        self.send(response)
        actions, self.after_response = self.after_response, []
        for action in actions:
            action()
        return True

    def _service(self, request: protocol.ConfirmedRequest) -> bytes:
        server, model = self.server, self.server.model
        invoke, service, content = request.invoke_id, request.service, request.content
        if service == pdu.SERVICE_GET_NAME_LIST:
            object_class, domain, after = protocol.get_name_list_request(content)
            if domain is not None and domain not in model.logical_devices:
                return protocol.confirmed_error(invoke, ERROR_DEFINITION, _OBJECT_UNDEFINED)
            names = self._name_list(object_class, domain, after)
            start = bisect.bisect_right(names, after) if after is not None else 0
            page, room = [], self.pdu_size - 64
            for name in names[start:]:
                room -= len(name) + 2
                if room < 0:
                    break
                page.append(name)
            more = start + len(page) < len(names)
            if more and not page:  # no room for one name: an empty page would be asked for again, for ever
                return protocol.confirmed_error(invoke, ERROR_SERVICE, 0)
            return protocol.confirmed_response(invoke, service, protocol.get_name_list_response(page, more))
        if service == 2:  # identify
            return protocol.confirmed_response(invoke, service, protocol.identify_response(
                server.vendor, server.model_name, server.revision))
        if service == pdu.SERVICE_READ:
            variables, with_result = protocol.read_request(content)
            if isinstance(variables, ObjectName):  # a data set
                members = model.data_sets.get(variables)
                if members is None:
                    return protocol.confirmed_error(invoke, ERROR_DEFINITION, _OBJECT_UNDEFINED)
                results = [model.read(m) for m in members]
                spec = ber.encode_tlv(0xA1, pdu.encode_object_name(variables)) if with_result else None
                return protocol.confirmed_response(invoke, service, protocol.read_response(results, spec))
            return protocol.confirmed_response(invoke, service, protocol.read_response([self._read(v) for v in variables]))
        if service == pdu.SERVICE_WRITE:
            variables, values = protocol.write_request(content)
            if isinstance(variables, ObjectName):  # a data set
                data_set = model.data_sets.get(variables)
                if data_set is None:
                    return protocol.confirmed_error(invoke, ERROR_DEFINITION, _OBJECT_UNDEFINED)
                variables = data_set
            if len(variables) != len(values):
                raise ValueError(f"{len(variables)} variables, {len(values)} values")  # a reject, invalid-argument
            errors = [self._write(name, value) for name, value in zip(variables, values)]
            return protocol.confirmed_response(invoke, service, protocol.write_response(errors))
        if service == pdu.SERVICE_GET_VARIABLE_ACCESS_ATTRIBUTES:
            node = model.node(protocol.object_name_request(content))
            if node is None:
                return protocol.confirmed_error(invoke, ERROR_DEFINITION, _OBJECT_UNDEFINED)
            return protocol.confirmed_response(invoke, service, protocol.get_variable_access_attributes_response(node.mms_type))
        if service == pdu.SERVICE_GET_NAMED_VARIABLE_LIST_ATTRIBUTES:
            members = model.data_sets.get(protocol.object_name_request(content))
            if members is None:
                return protocol.confirmed_error(invoke, ERROR_DEFINITION, _OBJECT_UNDEFINED)
            return protocol.confirmed_response(invoke, service, protocol.get_named_variable_list_attributes_response(members))
        return protocol.reject(invoke, reason=1, code=1)  # unrecognized-service

    def _name_list(self, object_class: int, domain: Optional[str], after: Optional[str]) -> list[str]:
        """What GetNameList lists: made at the first page, kept for the pages that follow (continueAfter)."""
        key = (object_class, domain)
        if after is None or self._names is None or self._names[0] != key:
            self._names = (key, self.server.names(object_class, domain))
        return self._names[1]

    def _read(self, name: ObjectName) -> Union[IECData, int]:
        for hook in self.server.read_hooks:
            result = hook(self, name)
            if result is not None:
                return result
        return self.server.model.read(name)

    def _write(self, name: ObjectName, value: IECData) -> Optional[int]:
        for hook in self.server.write_hooks:
            result = hook(self, name, value)
            if result is True:
                return None  # handled
            if isinstance(result, int) and not isinstance(result, bool):
                return result  # handled, refused
        return self.server.model.write(name, value)


def _listen(host: str, port: int) -> socket.socket:
    """A listening socket on an IPv4 or IPv6 address, or on the first one a name gives."""
    family, kind, proto, _name, address = socket.getaddrinfo(
        host or None, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)[0]
    sock = socket.socket(family, kind, proto)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6 and address[0] == "::":
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass  # IPv6 alone
        sock.bind(address)
        sock.listen(16)
    except OSError:
        sock.close()
        raise
    return sock


class MmsServer:
    """Serves ``model`` on ``host``:``port`` (port 0 picks a free one; see :attr:`port`).

    ``report_buffer_bytes`` bounds the memory of each BRCB's buffer
    (:mod:`.reporting`); ``report_memory``, when given, bounds that of all
    of them together, each BRCB taking an equal share, so that the bound
    stays the same whatever the number of blocks. ``send_timeout``, ``send_queue_bytes`` and
    ``keepalive`` (seconds, None for the system's TCP defaults) drop clients
    that stop reading or vanish (module notes). ``association_timeout``
    (seconds, None for none) drops a connection that has not completed COTP
    and the association by then. A connection beyond ``max_connections``
    (None for no bound) is closed as soon as it is accepted.

    ``host`` is an IPv4 or IPv6 address, or a name; ``::`` takes both where
    the system lets it. There is no authentication and no encryption: who
    reaches the port reads, writes and commands.

    :meth:`stop` then :meth:`start` serves again, with the report buffers
    and reservations as they were.
    """

    def __init__(self, model: IedModel, host: str = "0.0.0.0", port: int = 102, *, vendor: str = "open61850",
                 model_name: str = "open61850", revision: str = __version__, max_pdu_size: int = 65000,
                 max_outstanding: int = 5, nesting_level: int = 10, reports: bool = True, controls: bool = True,
                 setting_groups: bool = True, report_buffer_bytes: int = BUFFER_BYTES,
                 report_memory: Optional[int] = None, send_timeout: float = 10.0,
                 send_queue_bytes: int = 16 << 20, keepalive: Optional[float] = 20.0,
                 association_timeout: Optional[float] = 10.0, max_connections: Optional[int] = 100) -> None:
        self.model = model
        self.max_connections = max_connections
        self._serving = 0  # connections accepted and not closed yet, associated or not
        self._gone = threading.Condition()
        self.association_timeout = association_timeout
        self.report_buffer_bytes = report_buffer_bytes
        self.report_memory = report_memory
        self.send_timeout, self.send_queue_bytes, self.keepalive = send_timeout, send_queue_bytes, keepalive
        self.host = host
        self.port = port
        self.vendor, self.model_name, self.revision = vendor, model_name, revision
        self.max_pdu_size, self.max_outstanding, self.nesting_level = max_pdu_size, max_outstanding, nesting_level
        # Hooks see every write first: True = done, an int = refused with that DataAccessError,
        # None = not theirs (reports and controls plug in here).
        self.write_hooks: list[WriteHook] = []
        self.close_hooks: list[Callable[[ServerConnection], None]] = []
        # Read hooks answer some reads themselves (a value or an error code), None = not theirs.
        self.read_hooks: list[Callable[[ServerConnection, ObjectName], Optional[Union[IECData, int]]]] = []
        self.controls_enabled = controls
        self.controls: Optional[ControlEngine] = None
        self.reports_enabled = reports
        self.reports: Optional[ReportEngine] = None
        self.setting_groups_enabled = setting_groups
        self.setting_groups: Optional[SettingGroupEngine] = None
        self.connections: list[ServerConnection] = []
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def names(self, object_class: int, domain: Optional[str]) -> list[str]:
        """What GetNameList lists, sorted."""
        model = self.model
        if object_class == pdu.OBJECT_CLASS_DOMAIN:
            return sorted(model.logical_devices) if domain is None else []
        if domain is None:
            return []
        if object_class == pdu.OBJECT_CLASS_NAMED_VARIABLE:
            return model.names(domain)
        if object_class == pdu.OBJECT_CLASS_NAMED_VARIABLE_LIST:
            return sorted(n.item for n in model.data_sets if n.domain == domain)
        return []

    def start(self) -> None:
        if self._sock is not None:
            raise RuntimeError("already started")
        # First: an address in use leaves nothing behind.
        sock = _listen(self.host, self.port)
        if self.reports_enabled:
            if self.reports is None:
                self.reports = ReportEngine(self)
            else:
                self.reports.start()
        if self.controls_enabled and self.controls is None:
            self.controls = ControlEngine(self)
        if self.setting_groups_enabled and self.setting_groups is None and self.model.setting_groups:
            self.setting_groups = SettingGroupEngine(self)
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._thread = threading.Thread(target=self._accept_loop, args=(sock,), name="mms-server", daemon=True)
        self._thread.start()

    def _accept_loop(self, sock: socket.socket) -> None:
        while True:
            try:
                client, peer = sock.accept()
            except OSError as exc:
                if self._sock is not sock or exc.errno in (errno.EBADF, errno.EINVAL):
                    return  # closed by stop()
                time.sleep(0.1)  # EMFILE, ENOBUFS, ECONNABORTED...: the next connection may well be accepted
                continue
            with self._gone:
                if self.max_connections is not None and self._serving >= self.max_connections:
                    client.close()
                    continue
                self._serving += 1
            threading.Thread(target=self._serve, args=(client, peer), name=f"mms-{peer[0]}", daemon=True).start()

    def _serve(self, client: socket.socket, peer: tuple) -> None:
        try:
            self._serve_client(client, peer)
        finally:
            with self._gone:
                self._serving -= 1
                self._gone.notify_all()

    def _serve_client(self, client: socket.socket, peer: tuple) -> None:
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            # One that trickles is caught by the age of the PDU it carries (ServerConnection.send).
            watch_peer(client, send_timeout=self.send_timeout, keepalive=self.keepalive)
            client.settimeout(self.association_timeout)  # back to blocking once associated
            iso = protocol.accept_cotp(client)
            iso.max_tsdu = _BEFORE_ASSOCIATION
        except (TransportError, OSError):
            client.close()
            return
        connection = ServerConnection(self, iso, peer)
        with self._lock:
            self.connections.append(connection)
        if self._sock is None:  # stop() closed the others meanwhile
            connection.close()
        connection.serve()

    def _forget(self, connection: ServerConnection) -> None:
        for hook in list(self.close_hooks):
            hook(connection)
        with self._lock:  # last: stop() waits for it, then stops what the hooks work with
            if connection in self.connections:
                self.connections.remove(connection)

    def broadcast(self, mms_pdu: bytes, to: Optional[ServerConnection] = None) -> None:
        """Send an unconfirmed PDU to one connection, or to every one."""
        targets = [to] if to is not None else list(self.connections)
        for connection in targets:
            try:
                connection.send(mms_pdu)
            except OSError:
                connection.close()

    def stop(self) -> None:
        sock, self._sock = self._sock, None  # first: the accept loop then knows an error is the end
        if sock is not None:
            try:
                # On Linux close() alone leaves the thread in accept() and the port bound.
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        for connection in list(self.connections):
            connection.close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self.reports is not None:
            with self._gone:  # the clients' blocks are disabled as their connections end
                self._gone.wait_for(lambda: not self.connections, timeout=2)
            self.reports.stop()

    def __enter__(self) -> MmsServer:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()
