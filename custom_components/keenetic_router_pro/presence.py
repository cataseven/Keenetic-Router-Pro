"""Home / away of iPhones and iPads.

They go into deep sleep and then ignore ping, so ping makes them flap. The
router keeps listing a phone as connected for about ten minutes after it
left. What does work: the Wi-Fi chip answers ARP even while the phone sleeps.

So these clients are asked over ARP every few seconds and are away once they
have given no sign of life for APPLE_AWAY_AFTER seconds. A sign of life is an
ARP packet or a ping answer from the phone, or the router having seen it.

ARP only works when Home Assistant is on the phone's own network and may open
a raw socket. Otherwise the router's ``last-seen`` alone decides. Home
Assistant needs no extra package for either.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import struct
from collections.abc import Callable
from typing import Any

from homeassistant.core import HomeAssistant, callback

from .coordinator import KeeneticCoordinator, KeeneticPingCoordinator

_LOGGER = logging.getLogger(__name__)

APPLE_KEYWORDS = ("apple", "iphone", "ipad")

# Away this long after the last sign of life, if the phone answers ARP.
APPLE_AWAY_AFTER = 15
# ... and only if at least this many questions in a row stayed unanswered, so
# a busy Home Assistant that asked nothing does not send anyone away.
APPLE_MIN_MISSED = 3
# Without ARP. The router refreshes ``last-seen`` of a sleeping iPhone every
# 25 s at the latest (99.8 % of 29,882 samples), so 15 s is impossible here.
ROUTER_AWAY_AFTER = 30

ARP_INTERVAL = 3
# Somebody went quiet: ask every second until they answer or are away.
ARP_INTERVAL_QUIET = 1

_ETH_P_ARP = 0x0806
_ARPHRD_ETHER = 1


def is_apple_name(*names: Any) -> bool:
    """Does one of these names say that the client is an Apple device?"""
    return any(
        keyword in str(name or "").lower()
        for name in names
        for keyword in APPLE_KEYWORDS
    )


def _mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def build_arp_request(src_mac: bytes, src_ip: str, target_ip: str) -> bytes:
    """Ethernet broadcast: who has target_ip? tell src_ip."""
    return (
        b"\xff" * 6 + src_mac + struct.pack("!H", _ETH_P_ARP)
        + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        + src_mac + socket.inet_aton(src_ip)
        + b"\x00" * 6 + socket.inet_aton(target_ip)
    ).ljust(60, b"\x00")


def parse_arp_sender(frame: bytes) -> str | None:
    """MAC address of the device that sent this ARP packet."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x06":
        return None
    if frame[14:20] != b"\x00\x01\x08\x00\x06\x04":
        return None
    return frame[22:28].hex(":")


def on_link_interface(route_table: str, ip: str) -> str | None:
    """Interface that reaches ``ip`` directly; None if a gateway is needed.

    ``route_table`` is the text of /proc/net/route.
    """
    target = int.from_bytes(socket.inet_aton(ip), "little")
    best: tuple[int, int, str | None] | None = None
    for line in route_table.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        try:
            destination, gateway, flags, metric, mask = (
                int(fields[1], 16), int(fields[2], 16), int(fields[3], 16),
                int(fields[6]), int(fields[7], 16),
            )
        except ValueError:
            continue
        if not flags & 1 or target & mask != destination:
            continue
        # Longest prefix first, then the lowest metric.
        rank = (mask.bit_count(), -metric, None if gateway else fields[0])
        if best is None or rank[:2] > best[:2]:
            best = rank
    return best[2] if best else None


class ArpWatcher:
    """Asks for MAC addresses and reports every ARP packet that comes in."""

    def __init__(
        self, hass: HomeAssistant, on_packet: Callable[[str], None]
    ) -> None:
        self._hass = hass
        self._on_packet = on_packet
        self._sockets: dict[str, socket.socket] = {}
        self._reading: set[str] = set()
        self._closed = False
        # Set for good when this system does not let us use raw sockets.
        self.unavailable = not hasattr(socket, "AF_PACKET")

    def _prepare(self, ips: set[str]) -> dict[str, tuple[str, str]]:
        """Executor: open sockets; return {ip: (interface, our address)}."""
        with open("/proc/net/route", encoding="ascii") as file:
            routes = file.read()
        result: dict[str, tuple[str, str]] = {}
        for ip in ips:
            interface = on_link_interface(routes, ip)
            if interface is None:
                continue
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.connect((ip, 9))  # sends nothing, picks our address
                    source = probe.getsockname()[0]
                if interface not in self._sockets:
                    self._sockets[interface] = self._open(interface)
            except PermissionError:
                raise
            except OSError as err:
                _LOGGER.debug("ARP is not usable on %s: %s", interface, err)
                continue
            result[ip] = (interface, source)
        if self._closed:  # unloaded meanwhile
            for sock in self._sockets.values():
                sock.close()
            self._sockets.clear()
            return {}
        return result

    @staticmethod
    def _open(interface: str) -> socket.socket:
        sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(_ETH_P_ARP)
        )
        try:
            sock.setblocking(False)
            sock.bind((interface, 0))
            if sock.getsockname()[3] != _ARPHRD_ETHER:
                raise OSError("not an Ethernet interface")
        except OSError:
            sock.close()
            raise
        return sock

    async def async_ask(self, targets: dict[str, str]) -> set[str]:
        """Ask for {mac: ip}; return the MACs a question was sent for."""
        if self.unavailable or not targets:
            return set()
        try:
            paths = await self._hass.async_add_executor_job(
                self._prepare, set(targets.values())
            )
        except PermissionError:
            self.unavailable = True
            for interface in list(self._sockets):
                self._close(interface)
            _LOGGER.info(
                "Home Assistant may not open raw sockets here, so iPhones and "
                "iPads cannot be asked over ARP. The router's last-seen time "
                "decides instead and they turn away a little later"
            )
            return set()
        except OSError as err:
            _LOGGER.debug("ARP is not usable right now: %s", err)
            paths = {}
        for interface in set(self._sockets) - self._reading:
            self._hass.loop.add_reader(
                self._sockets[interface].fileno(), self._read, interface
            )
            self._reading.add(interface)
        asked: set[str] = set()
        for mac, ip in targets.items():
            if ip not in paths:
                continue
            interface, source = paths[ip]
            sock = self._sockets.get(interface)
            if sock is None:
                continue
            try:
                sock.send(build_arp_request(sock.getsockname()[4], source, ip))
            except OSError as err:
                _LOGGER.debug("ARP request on %s failed: %s", interface, err)
                self._close(interface)
                continue
            asked.add(mac)
        return asked

    @callback
    def _read(self, interface: str) -> None:
        sock = self._sockets.get(interface)
        if sock is None:
            return
        # Bounded, so an ARP storm cannot hold up Home Assistant.
        for _ in range(64):
            try:
                frame = sock.recv(128)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as err:
                _LOGGER.debug("Reading ARP on %s failed: %s", interface, err)
                self._close(interface)
                return
            mac = parse_arp_sender(frame)
            if mac:
                self._on_packet(mac)

    def _close(self, interface: str) -> None:
        sock = self._sockets.pop(interface, None)
        if sock is not None:
            self._hass.loop.remove_reader(sock.fileno())
            self._reading.discard(interface)
            sock.close()

    def close(self) -> None:
        """Close all sockets for good."""
        self._closed = True
        for interface in list(self._sockets):
            self._close(interface)


class ApplePresence:
    """Decides home / away for the tracked iPhones and iPads."""

    def __init__(
        self,
        hass: HomeAssistant,
        coordinator: KeeneticCoordinator,
        ping_coordinator: KeeneticPingCoordinator,
        tracked_clients: list[Any],
    ) -> None:
        self._hass = hass
        self._coordinator = coordinator
        self._ping_coordinator = ping_coordinator
        self._labels: dict[str, str] = {}
        self._ips: dict[str, str] = {}
        for item in tracked_clients:
            if not isinstance(item, dict) or not item.get("mac"):
                continue
            mac = str(item["mac"]).lower()
            self._labels[mac] = str(item.get("name") or "")
            self._remember_ip(mac, item.get("ip"))
        # Never shrinks: the router forgets the host name of a phone that is
        # gone, and that must not switch it to another way of tracking.
        self._apple = {
            mac for mac, label in self._labels.items() if is_apple_name(label)
        }
        self._arp = ArpWatcher(hass, self._handle_arp)
        self._answers_arp: set[str] = set()
        self._missed: dict[str, int] = {}
        self._sign: dict[str, tuple[float, str]] = {}
        self._router: dict[str, bool] = {}
        self._reported: dict[str, bool] = {}
        self._listeners: dict[str, Callable[[], None]] = {}
        self._unsubscribe: list[Callable[[], None]] = []
        self._task: asyncio.Task | None = None

    # -- life cycle ----------------------------------------------------

    @callback
    def async_start(self) -> None:
        """Listen to both coordinators. Call before the entities do.

        Listeners run in order of registration, so the entities then always
        see the verdict of the same update.
        """
        self._unsubscribe = [
            self._coordinator.async_add_listener(self._handle_router),
            self._ping_coordinator.async_add_listener(self._handle_ping),
        ]
        self._handle_router()
        self._handle_ping()

    @callback
    def async_stop(self) -> None:
        """Stop asking and release the sockets."""
        for unsubscribe in self._unsubscribe:
            unsubscribe()
        self._unsubscribe = []
        if self._task is not None:
            self._task.cancel()
            self._task = None
        self._arp.close()

    @callback
    def async_add_listener(
        self, mac: str, update: Callable[[], None]
    ) -> Callable[[], None]:
        """Call ``update`` when this client comes home or leaves."""
        self._listeners[mac] = update

        @callback
        def _remove() -> None:
            self._listeners.pop(mac, None)

        return _remove

    # -- verdict -------------------------------------------------------

    def is_apple(self, mac: str) -> bool:
        """Is this client an iPhone, iPad or other Apple device?"""
        return mac in self._apple

    def uses_arp(self, mac: str) -> bool:
        """Has this client answered over ARP since the start?"""
        return mac in self._answers_arp

    def is_home(self, mac: str) -> bool:
        """Is this client connected to the network?"""
        if self._age(mac) < APPLE_AWAY_AFTER:
            return True
        if mac in self._answers_arp and self._missed.get(mac, 0) >= APPLE_MIN_MISSED:
            return False
        # ARP cannot tell, so the router's word counts.
        return self._router.get(mac, False)

    def source(self, mac: str) -> str:
        """What says that the client is home."""
        if self._age(mac) < APPLE_AWAY_AFTER:
            return self._sign[mac][1]
        return "router" if self.is_home(mac) else "unreachable"

    def _age(self, mac: str) -> float:
        sign = self._sign.get(mac)
        return self._hass.loop.time() - sign[0] if sign else float("inf")

    # -- signs of life -------------------------------------------------

    def _seen(self, mac: str, when: float, source: str) -> None:
        sign = self._sign.get(mac)
        if sign is None or when > sign[0]:
            self._sign[mac] = (when, source)

    def _remember_ip(self, mac: str, ip: Any) -> None:
        # The last good address stays: the router blanks it when the phone
        # leaves, and asking for it is how a return is noticed at once.
        if KeeneticPingCoordinator._is_valid_ip(ip):
            try:
                socket.inet_aton(str(ip).strip())
            except OSError:
                return
            self._ips[mac] = str(ip).strip()

    @callback
    def _handle_arp(self, mac: str) -> None:
        if mac not in self._apple:
            return
        self._answers_arp.add(mac)
        self._missed[mac] = 0
        self._seen(mac, self._hass.loop.time(), "arp")
        self._report(mac)

    @callback
    def _handle_ping(self) -> None:
        if not self._ping_coordinator.last_update_success:
            return
        now = self._hass.loop.time()
        for mac, answered in (self._ping_coordinator.data or {}).items():
            if answered and mac in self._apple:
                self._seen(mac, now, "ping")
                self._report(mac)

    @callback
    def _handle_router(self) -> None:
        # After a failed poll the data is the old one, and an old last-seen
        # must not count as news.
        if not self._coordinator.last_update_success:
            return
        now = self._hass.loop.time()
        rows = {
            str(row.get("mac") or "").lower(): row
            for row in (self._coordinator.data or {}).get("clients") or []
            if isinstance(row, dict)
        }
        for mac, label in self._labels.items():
            row = rows.get(mac) or {}
            self._remember_ip(mac, row.get("ip"))
            if mac not in self._apple:
                if not is_apple_name(label, row.get("name"), row.get("hostname")):
                    continue
                self._apple.add(mac)
            connected = self._row_connected(row)
            try:
                last_seen: float | None = max(0.0, float(row["last-seen"]))
            except (KeyError, TypeError, ValueError):
                last_seen = None
            home = connected and (last_seen is None or last_seen <= ROUTER_AWAY_AFTER)
            self._router[mac] = home
            if home and mac not in self._sign:
                # First look after a start: give ARP a moment to answer.
                self._seen(mac, now, "router")
            elif connected and last_seen is not None:
                # The router rounds down to whole seconds.
                self._seen(mac, now - last_seen - 1, "router")
            self._report(mac)
        if self._apple and self._task is None:
            self._task = self._hass.async_create_background_task(
                self._run(), "keenetic_router_pro iPhone presence"
            )

    @staticmethod
    def _row_connected(row: dict[str, Any]) -> bool:
        """The router's own opinion. ``active`` wins over ``link``.

        After an iPhone has left, ``link`` can stay "up" while ``active`` is
        already False. On mesh nodes ``link`` is missing.
        """
        active = row.get("active")
        if isinstance(active, str):
            active = active.lower() in ("true", "yes", "1", "up", "online")
        if active is not None:
            return bool(active)
        return str(row.get("link") or "").lower() == "up"

    # -- asking --------------------------------------------------------

    async def _run(self) -> None:
        while True:
            try:
                asked = await self._arp.async_ask(
                    {mac: self._ips[mac] for mac in self._apple if mac in self._ips}
                )
            except Exception:  # noqa: BLE001 - presence must not stop for good
                _LOGGER.debug("Asking over ARP failed", exc_info=True)
                asked = set()
            # Whoever was not asked starts at 0 again: then the router decides.
            self._missed = {mac: self._missed.get(mac, 0) + 1 for mac in asked}
            for mac in list(self._apple):
                self._report(mac)
            await asyncio.sleep(self._pause())

    def _pause(self) -> float:
        """Until the next question, or until somebody's time is up."""
        pause: float = ARP_INTERVAL
        for age in map(self._age, self._apple):
            if age < APPLE_AWAY_AFTER:
                pause = min(pause, APPLE_AWAY_AFTER - age)
                if age > ARP_INTERVAL:
                    pause = min(pause, ARP_INTERVAL_QUIET)
        return max(0.05, pause)

    @callback
    def _report(self, mac: str) -> None:
        """Tell the entity, but only when the verdict changed."""
        home = self.is_home(mac)
        if self._reported.get(mac) == home:
            return
        self._reported[mac] = home
        if update := self._listeners.get(mac):
            update()
