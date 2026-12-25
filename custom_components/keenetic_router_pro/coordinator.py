"""DataUpdateCoordinator for Keenetic Router Pro."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import KeeneticClient
from .const import (
    DOMAIN,
    FAST_SCAN_INTERVAL,
    CLOUD_SCAN_INTERVAL,
    IPSEC_DIAGNOSTIC_FIRST_DELAY,
    IPSEC_DIAGNOSTIC_INTERVAL,
    PING_SCAN_INTERVAL,
    DEFAULT_PING_INTERVAL,
)

import logging

_LOGGER = logging.getLogger(f"custom_components.{DOMAIN}.coordinator")

# How long a failed SSTP server read may be bridged with the last answer
# before the sessions sensor goes unavailable (issue #74).
_SSTP_STALE_SECONDS = 120.0

# ICMP ping için icmplib kullanıyoruz (Home Assistant Ping entegrasyonu gibi)
try:
    from icmplib import async_ping, SocketPermissionError
    ICMPLIB_AVAILABLE = True
except ImportError:
    ICMPLIB_AVAILABLE = False
    _LOGGER.warning("icmplib not available, ping-based tracking will not work")


class KeeneticCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Tek yerden tüm router verisini toplayan coordinator."""

    def __init__(self, hass: HomeAssistant, client: KeeneticClient) -> None:
        """Initialize the coordinator."""
        # Issue #43 follow-up: a cloud-KeenDNS router is polled on a
        # gentler interval so the steady-state RCI request rate stays
        # under the hosted proxy's per-source limit. Direct-LAN routers
        # keep the snappy default. (Burst smoothing within a tick and
        # transparent 401 re-auth live in the API client.)
        scan_interval = (
            CLOUD_SCAN_INTERVAL
            if getattr(client, "cloud_mode", False)
            else FAST_SCAN_INTERVAL
        )
        super().__init__(
            hass,
            _LOGGER,
            name="keenetic_router_pro",
            update_interval=timedelta(seconds=scan_interval),
        )
        self.client = client
        # Set while reading the SSTP server keeps failing (loop time).
        self._sstp_fail_since: float | None = None
        # Issue #69: device registry id of the router device. Written by
        # async_setup_entry before platforms are forwarded, so every
        # sub-device entity can link itself with ``via_device_id``.
        self.main_device_id: str | None = None
        # Last ``show log`` scan for IPsec trouble, see below.
        self._ipsec_diagnostics: dict[str, Any] = {}
        self._ipsec_diagnostics_task: asyncio.Task | None = None
        self._ipsec_diagnostics_next: float | None = None

    def _schedule_ipsec_diagnostics(self, has_tunnels: bool) -> None:
        """Scan the router log for IPsec trouble now and then.

        This used to run on every poll and made each one, and the start
        of Home Assistant, about 7.5 seconds longer: the router answers
        no other request while it prints its log. It only serves the
        site-to-site IPsec sensors, so without a tunnel it never runs.
        """
        if not has_tunnels:
            self._ipsec_diagnostics = {}
            return
        now = self.hass.loop.time()
        if self._ipsec_diagnostics_next is None:
            self._ipsec_diagnostics_next = now + IPSEC_DIAGNOSTIC_FIRST_DELAY
        task = self._ipsec_diagnostics_task
        if now < self._ipsec_diagnostics_next or (task and not task.done()):
            return
        self._ipsec_diagnostics_next = now + IPSEC_DIAGNOSTIC_INTERVAL

        async def _scan() -> None:
            # Never raises; {} when the log cannot be read.
            self._ipsec_diagnostics = await self.client.async_get_ipsec_diagnostics()

        self._ipsec_diagnostics_task = self.hass.async_create_background_task(
            _scan(), "keenetic_router_pro ipsec diagnostics"
        )

    def async_cancel_ipsec_diagnostics(self) -> None:
        """Stop a running log scan when the entry is unloaded."""
        if self._ipsec_diagnostics_task is not None:
            self._ipsec_diagnostics_task.cancel()

    def _raise_if_credentials_rejected(self) -> None:
        if getattr(self.client, "credentials_rejected", False):
            raise ConfigEntryAuthFailed(
                "The router rejected the user name or password"
            )

    async def _async_update_data(self) -> dict[str, Any]:
        """Fetch all router data with bounded, staged parallelism.
 
        The Keenetic RCI endpoint is a single HTTP surface served by a
        modest router CPU, so we cap concurrency at 4 in-flight calls
        with a semaphore. Calls are split into dependency stages:
 
          * Stage 1 has no dependencies and runs first.
          * Stage 2 needs ``interfaces`` from stage 1.
          * Stage 3 needs results from stages 1 and 2 (WiFi passwords
            per SSID, USB devices per connected mesh node).
 
        Within each stage we use ``asyncio.gather`` with
        ``return_exceptions=True`` so a single failing endpoint can no
        longer kill the whole update tick — failed fetches are
        normalised to safe defaults of the same shape the downstream
        code expects, and the next tick simply retries them.
        """
        sem = asyncio.Semaphore(4)
 
        async def _bounded(
            func: Callable[..., Awaitable[Any]], *args: Any, **kwargs: Any
        ) -> Any:
            """Run one fetch with at most 4 RCI calls in flight.

            ``func`` is a callable (normally a bound KeeneticClient
            method), never an already-created coroutine: the coroutine
            object is only produced once the semaphore has been
            acquired.

            Issue #65: the previous form ``_bounded(client.async_x())``
            built every coroutine eagerly while gather's argument list
            was evaluated. Wrappers parked on the semaphore (14 of the
            18 stage-1 calls) had not reached ``await coro`` yet, so a
            cancelled tick — HA restart, config entry reload, unload —
            destroyed them at the ``async with`` line and the untouched
            coroutines raised "coroutine ... was never awaited" when
            garbage collected. Creating the coroutine inside the
            semaphore leaves nothing to leak.

            Never pass a pre-built awaitable here; pass the callable
            plus its arguments so binding happens at call time.
            """
            async with sem:
                return await func(*args, **kwargs)
 
        # Nothing to ask the router while it refuses our credentials.
        self._raise_if_credentials_rejected()

        # Collected per-tick so we can emit a single warning instead of
        # silently defaulting every failing fetch at debug level.
        failed_fetches: list[tuple[str, BaseException]] = []

        def _ok(name, value, default, silent: bool = False):
            """Replace failed fetches with a safe default of the right shape.

            Failures are recorded in ``failed_fetches`` so the tick can
            emit a single aggregated warning at the end of stage 2, and
            so critical fetches can be checked for failure explicitly.

            Pass ``silent=True`` for endpoints that legitimately may
            not exist on all firmwares (e.g. optional components like
            IPsec site-to-site). The default is still substituted but
            the failure is not added to the warning aggregate — the
            api layer is expected to debug-log the reason itself.
            """
            if isinstance(value, BaseException):
                if not silent:
                    failed_fetches.append((name, value))
                _LOGGER.debug("Coordinator fetch %s failed: %s", name, value)
                return default
            return value
 
        # ---------- Stage 0: the two lists most other fetches need ----------
        # Fetched once and handed on. Each fetch below used to ask for its
        # own copy: 4x the interfaces and 3x the clients on every poll.
        interfaces, clients = await asyncio.gather(
            _bounded(self.client.async_get_interfaces),
            _bounded(self.client.async_get_clients),
            return_exceptions=True,
        )
        if isinstance(interfaces, BaseException):
            # Critical anyway (see below); do not wait for the rest first.
            self._raise_if_credentials_rejected()
            raise UpdateFailed(
                f"Critical router fetch failed (interfaces: {interfaces!r})"
            )
        # None lets a fetch ask for itself, as before.
        shared_clients = (
            None if isinstance(clients, BaseException) or not clients else clients
        )

        # ---------- Stage 1: independent fetches ----------
        (
            system,
            version,
            mesh_nodes,
            client_stats,
            host_policies,
            traffic_shapes,
            ndns_info,
            usb_storage,
            interface_stats,
            ping_check_status,
            crypto_maps,
            dns_proxy,
            lte_data_usage,
            lte_sim_slots,
            port_forwards,
        ) = await asyncio.gather(
            _bounded(self.client.async_get_system_info),
            _bounded(self.client.async_get_current_version_info),
            _bounded(self.client.async_get_mesh_nodes, shared_clients),
            _bounded(self.client.async_get_client_stats, shared_clients),
            _bounded(self.client.async_get_host_policies),
            # Sprint 11 (issue #42) — per-host bandwidth limits.
            # Best-effort fetch: routers without the ``traffic-shape``
            # component installed return an empty dict via the
            # capability cache and never get polled again.
            _bounded(self.client.async_get_traffic_shapes),
            _bounded(self.client.async_get_ndns_info),
            _bounded(self.client.async_get_usb_storage),
            _bounded(self.client.async_get_all_interface_stats, interfaces),
            _bounded(self.client.async_get_ping_check_status),
            _bounded(self.client.async_get_crypto_maps),
            # DNS proxy. Best-effort and silent: a router without DoH
            # support returns an empty dict, the capability cache stops
            # it being polled again, and an absent endpoint must not
            # produce per-tick warnings.
            _bounded(self.client.async_get_dns_proxy_status),
            # Sprint 12 (issue #47) — LTE data-usage / monthly quota
            # for cellular WANs. Silent fetch: routers without a
            # cellular interface return {} and never get re-polled
            # once the capability cache fires.
            _bounded(self.client.async_get_lte_data_usage, interfaces),
            # Sprint 13 (issue #51) — current SIM slot per cellular
            # interface, sourced from the *running config* endpoint
            # (NOT the status one — same field name, different meaning).
            # Silent fetch: routers without an LTE/USB modem return {}.
            _bounded(self.client.async_get_lte_sim_slots, interfaces),
            # Port forwarding rules (``ip static``). Served from the
            # client's one-minute cache, so this asks the router about
            # once a minute; firmwares without the endpoint are cached
            # as absent and never asked again. Silent like the other
            # optional features.
            _bounded(self.client.async_get_port_forwards),
            return_exceptions=True,
        )
 
        system = _ok("system_info", system, {})
        version = _ok("current_version", version, {})
        interfaces = _ok("interfaces", interfaces, [])
        clients = _ok("clients", clients, [])
        mesh_nodes = _ok("mesh_nodes", mesh_nodes, [])
        client_stats = _ok("client_stats", client_stats, {})
        host_policies = _ok("host_policies", host_policies, {})
        # Silent: routers without traffic-shape component return {}.
        traffic_shapes = _ok("traffic_shapes", traffic_shapes, {}, silent=True)
        # Silent: most setups don't have a cellular interface.
        lte_data_usage = _ok("lte_data_usage", lte_data_usage, {}, silent=True)
        lte_sim_slots = _ok("lte_sim_slots", lte_sim_slots, {}, silent=True)
        port_forwards = _ok("port_forwards", port_forwards, {}, silent=True)
        ndns_info = _ok("ndns_info", ndns_info, {})
        usb_storage = _ok("usb_storage", usb_storage, [])
        interface_stats = _ok("interface_stats", interface_stats, {})
        ping_check_status = _ok("ping_check_status", ping_check_status, {})
        # Silent: routers without DoH or IPsec components return empty.
        dns_proxy = _ok("dns_proxy", dns_proxy, {}, silent=True)
        # Crypto maps: not every router/firmware has the IPsec component,
        # so this endpoint may be unavailable. Mark the fetch as silent
        # so an absent endpoint doesn't produce a warning on every tick —
        # the api layer already debug-logs the reason.
        crypto_maps_read = not isinstance(crypto_maps, BaseException)
        crypto_maps = _ok(
            "crypto_maps", crypto_maps, {}, silent=True
        )

        # The router refused the user name or password during this tick
        # (typically: the password was changed on the router). Ask the
        # user for new credentials; Home Assistant stops polling until
        # then, and the client no longer tries to sign in, so a wrong
        # password is not retried against the router's brute-force ban.
        self._raise_if_credentials_rejected()

        # Fail-fast on critical fetches. If the router is unreachable,
        # auth has expired, or the RCI surface is down, ``system_info``
        # and ``interfaces`` are the two calls that MUST succeed — every
        # downstream computation depends on them. Letting them default
        # to ``{}`` / ``[]`` would produce a ghost-mode tick where every
        # entity silently shows "zero/empty" instead of ``unavailable``,
        # masking real outages. Raise ``UpdateFailed`` so HA marks the
        # coordinator as failed and retries on the next tick.
        critical_failures = [
            (name, err) for name, err in failed_fetches
            if name in ("system_info", "interfaces")
        ]
        if critical_failures:
            details = ", ".join(f"{n}: {e!r}" for n, e in critical_failures)
            raise UpdateFailed(f"Critical router fetch failed ({details})")
 
        merged_system = {**system, **version}
        # Asked after stage 1 because the answer is tied to the firmware
        # running now. Mostly served from the client's hourly cache, so
        # this costs a request about once an hour.
        version_available = await self.client.async_get_available_version_info(
            merged_system.get("title") or merged_system.get("release")
        )
        # False until the router has answered once for this firmware;
        # the update entity then reports "unknown" rather than
        # "up to date" (which would make HA drop a skipped update).
        merged_system["fw-update-known"] = version_available is not None
        version_available = version_available or {}
        merged_system["release-available"] = (
            version_available.get("title") or version_available.get("release")
        )
        merged_system["fw-update-sandbox"] = version_available.get("sandbox")
        # None when the router does not say; then the versions decide.
        merged_system["fw-update-available"] = version_available.get(
            "update-available"
        )

        # Issue #74: sessions of the router's own SSTP VPN server. Asked
        # only when the firmware lists the "sstp-server" component, so
        # other routers never see the request. A transient failure keeps
        # the last answer instead of turning the sensor unavailable.
        ndw = merged_system.get("ndw")
        loop = asyncio.get_running_loop()
        try:
            sstp_server = await self.client.async_get_sstp_server(
                ndw.get("components") if isinstance(ndw, dict) else None
            )
        except Exception as err:  # noqa: BLE001
            # Keep the last answer through a short blip only: a session
            # list that silently stays "current" would hide exactly the
            # disconnect the user wants to be told about.
            if self._sstp_fail_since is None:
                self._sstp_fail_since = loop.time()
                _LOGGER.info("Reading the SSTP server sessions failed: %r", err)
            if loop.time() - self._sstp_fail_since < _SSTP_STALE_SECONDS:
                sstp_server = (self.data or {}).get("sstp_server")
            else:
                sstp_server = None
        else:
            if self._sstp_fail_since is not None:
                _LOGGER.info("Reading the SSTP server sessions works again")
            self._sstp_fail_since = None
 
        # ---------- Stage 2: depends on stage-1 `interfaces` ----------
        # All of these accept a pre-fetched ``interfaces=`` argument so
        # we don't re-query the router for the same data once per call.
        (
            wifi,
            wireguard,
            vpn_tunnels,
            wan_status,
            wan_interfaces,
            traffic_stats,
            port_info,
            modem_temps,
        ) = await asyncio.gather(
            _bounded(self.client.async_get_wifi_networks, interfaces=interfaces),
            _bounded(self.client.async_get_wireguard_status, interfaces=interfaces),
            _bounded(self.client.async_get_vpn_tunnels, interfaces=interfaces),
            _bounded(self.client.async_get_wan_status, interfaces=interfaces),
            _bounded(self.client.async_get_wan_interfaces, interfaces=interfaces),
            _bounded(self.client.async_get_traffic_stats, interfaces=interfaces),
            _bounded(self.client.async_get_port_info, interfaces=interfaces),
            # Issue #87: AT+QTEMP, only for enabled sensors of Quectel
            # modems the router reports no temperature for; every 2 min.
            _bounded(self.client.async_get_modem_temperatures, interfaces),
            return_exceptions=True,
        )
 
        wifi = _ok("wifi", wifi, [])
        # Defaults must match the shape the api layer returns, not just
        # "something empty": async_get_wireguard_status and
        # async_get_vpn_tunnels both return {"profiles": {...}}, and the
        # consumers call .get("profiles") on them. Falling back to a list
        # here made a single failed fetch raise "'list' object has no
        # attribute 'get'" in switch.py's setup, taking the whole switch
        # platform down instead of degrading to "no tunnels".
        wireguard = _ok("wireguard", wireguard, {"profiles": {}})
        vpn_tunnels = _ok("vpn_tunnels", vpn_tunnels, {"profiles": {}})
        wan_status = _ok("wan_status", wan_status, {})
        wan_interfaces = _ok("wan_interfaces", wan_interfaces, [])
        traffic_stats = _ok("traffic_stats", traffic_stats, {})
        # async_get_port_info returns a list of port dicts.
        port_info = _ok("port_info", port_info, [])
        modem_temps = _ok("modem_temperatures", modem_temps, {}, silent=True)
        for wan in wan_interfaces:
            # On the WAN row, so a changed reading counts as a change there.
            if readings := modem_temps.get(wan.get("id")):
                wan["modem_temperatures"] = readings

        # Emit a single aggregated warning per tick for any non-critical
        # fetches that fell back to defaults. Keeping this above debug
        # ensures a user whose router is mostly-working-but-flaky sees
        # *something* in the default log level instead of silently
        # getting empty data for the affected entities.
        if failed_fetches:
            _LOGGER.warning(
                "Keenetic coordinator: %d fetch(es) failed this tick and "
                "fell back to defaults: %s",
                len(failed_fetches),
                ", ".join(name for name, _ in failed_fetches),
            )
 
        # ---------- Stage 3a: WiFi passwords (parallel, cached) ----------
        # We only fetch a password once per SSID/interface and cache it
        # in coordinator data so subsequent ticks skip these calls
        # entirely. The first tick after a fresh start does N parallel
        # fetches; every tick after that does zero.
        wifi_passwords: dict[str, str] = {}
        if self.data:
            wifi_passwords = dict(self.data.get("wifi_passwords", {}))
 
        missing_pw_targets = [
            (net.get("id"), net.get("ssid"))
            for net in wifi
            if net.get("id")
            and net.get("ssid")
            and net.get("id") not in wifi_passwords
        ]
        if missing_pw_targets:
            pw_results = await asyncio.gather(
                *(
                    _bounded(self.client.async_get_wifi_password, iface_id)
                    for iface_id, _ssid in missing_pw_targets
                ),
                return_exceptions=True,
            )
            for (iface_id, _ssid), pw in zip(missing_pw_targets, pw_results):
                if isinstance(pw, BaseException):
                    continue
                # Store the password if found, or "" sentinel so this
                # interface is permanently skipped on subsequent ticks.
                # Without this, None (returned for non-existent APs like
                # AccessPoint1) is never cached and re-queued every tick.
                wifi_passwords[iface_id] = pw if pw else ""
 
        # ---------- Stage 3b: Mesh USB (parallel per node) ----------
        # Each connected mesh node is queried directly at its own IP
        # for its USB storage. These calls are independent of each
        # other and of the main router, so they fan out cleanly.
        connected_nodes = [
            n for n in mesh_nodes if n.get("ip") and n.get("connected", False)
        ]
 
        async def _fetch_node_usb(node: dict[str, Any]) -> list[dict[str, Any]]:
            # Exceptions propagate out and are caught by the outer
            # ``gather(..., return_exceptions=True)``; one error handler
            # is clearer than two nested ones.
            node_ip = node.get("ip")
            cid = node.get("cid")
            node_name = node.get("name") or node.get("mac") or cid or node_ip
            node_usb = await self.client.async_get_mesh_node_usb(
                node_ip=node_ip,
                node_name=node_name,
                node_cid=cid or "",
            )
            if not node_usb:
                return []
            for dev in node_usb:
                dev["mesh_node_name"] = node_name
            return node_usb
 
        mesh_usb: list[dict[str, Any]] = []
        if connected_nodes:
            node_usb_results = await asyncio.gather(
                *(_bounded(_fetch_node_usb, n) for n in connected_nodes),
                return_exceptions=True,
            )
            for res in node_usb_results:
                if isinstance(res, BaseException):
                    continue
                mesh_usb.extend(res)
 
        # ---------- WAN enrichment (CPU-only, runs on already-fetched
        # data — logic unchanged from the sequential implementation) ----------
        #
        # We reuse the already-fetched ``interface_stats`` (show/interface/stat
        # for every interface) instead of firing extra RCI calls. Throughput
        # is computed as a delta against the previous coordinator tick.
        prev_wan_by_id: dict[str, dict[str, Any]] = {}
        if self.data:
            for prev in self.data.get("wan_interfaces", []) or []:
                pid = prev.get("id")
                if pid:
                    prev_wan_by_id[pid] = prev
        now_ts = asyncio.get_event_loop().time()
 
        def _to_int(v: Any) -> int:
            try:
                return int(v)
            except (TypeError, ValueError):
                return 0
 
        for wan in wan_interfaces:
            wan_id = wan.get("id")
            stats = (interface_stats or {}).get(wan_id) or {}
            rx_bytes = _to_int(
                stats.get("rxbytes")
                or stats.get("rx-bytes")
                or stats.get("rx_bytes")
            )
            tx_bytes = _to_int(
                stats.get("txbytes")
                or stats.get("tx-bytes")
                or stats.get("tx_bytes")
            )
            wan["rx_bytes"] = rx_bytes
            wan["tx_bytes"] = tx_bytes
            wan["rx_packets"] = _to_int(
                stats.get("rxpackets") or stats.get("rx-packets")
            )
            wan["tx_packets"] = _to_int(
                stats.get("txpackets") or stats.get("tx-packets")
            )
            wan["_sample_ts"] = now_ts
 
            # --- Authoritative ping-check override ---
            # When the router itself reports a ping-check result for
            # this WAN, trust it over the heuristic. Three cases:
            #   passing=True  -> internet_access=True (ping check ok)
            #   passing=False -> internet_access=False (real outage,
            #                    the case the feature request is about)
            #   passing=None  -> no real profile attached / mixed state
            #                    -> keep the heuristic value from api.py
            pc = ping_check_status.get(wan_id)
            if pc is not None:
                wan["ping_check"] = pc
                passing = pc.get("passing")
                if passing is True or passing is False:
                    wan["internet_access"] = passing
                    wan["internet_access_source"] = "ping_check"
                else:
                    wan["internet_access_source"] = "heuristic"
            else:
                wan["ping_check"] = None
                wan["internet_access_source"] = "heuristic"
 
            prev = prev_wan_by_id.get(wan_id)
            if prev and prev.get("_sample_ts"):
                dt = now_ts - float(prev.get("_sample_ts") or 0)
                if dt > 0:
                    d_rx = rx_bytes - _to_int(prev.get("rx_bytes"))
                    d_tx = tx_bytes - _to_int(prev.get("tx_bytes"))
                    # Counter wraps / resets (interface bounced): treat as 0.
                    wan["rx_throughput"] = max(0.0, d_rx / dt) if d_rx >= 0 else 0.0
                    wan["tx_throughput"] = max(0.0, d_tx / dt) if d_tx >= 0 else 0.0
                else:
                    wan["rx_throughput"] = 0.0
                    wan["tx_throughput"] = 0.0
            else:
                wan["rx_throughput"] = 0.0
                wan["tx_throughput"] = 0.0

        # ---------- Crypto map (site-to-site IPsec) enrichment ----------
        # Same delta pattern as the WAN block above. Counters reset to
        # zero whenever a phase2 SA rekeys or the tunnel bounces — the
        # negative-delta clamp keeps throughput sensors from spiking
        # to absurd negative values on those events.
        prev_cmap_by_name: dict[str, dict[str, Any]] = {}
        if self.data:
            for pname, pentry in (self.data.get("crypto_maps") or {}).items():
                if isinstance(pentry, dict):
                    prev_cmap_by_name[pname] = pentry

        for cmap_name, cmap in crypto_maps.items():
            cmap["_sample_ts"] = now_ts

            prev_cmap = prev_cmap_by_name.get(cmap_name)
            if prev_cmap and prev_cmap.get("_sample_ts"):
                dt = now_ts - float(prev_cmap.get("_sample_ts") or 0)
                if dt > 0:
                    d_rx = cmap["rx_bytes"] - _to_int(prev_cmap.get("rx_bytes"))
                    d_tx = cmap["tx_bytes"] - _to_int(prev_cmap.get("tx_bytes"))
                    cmap["rx_throughput"] = (
                        max(0.0, d_rx / dt) if d_rx >= 0 else 0.0
                    )
                    cmap["tx_throughput"] = (
                        max(0.0, d_tx / dt) if d_tx >= 0 else 0.0
                    )
                else:
                    cmap["rx_throughput"] = 0.0
                    cmap["tx_throughput"] = 0.0
            else:
                cmap["rx_throughput"] = 0.0
                cmap["tx_throughput"] = 0.0

        # Role labels: the interface with ``defaultgw: true`` is the
        # Default connection. The rest are Backup connection 1..N
        # ordered by priority descending (higher Keenetic priority =
        # next in line for failover).
        default_idx: int | None = None
        for i, wan in enumerate(wan_interfaces):
            if wan.get("defaultgw"):
                default_idx = i
                break
 
        def _prio_key(w: dict[str, Any]) -> int:
            p = w.get("priority")
            return -int(p) if isinstance(p, (int, float)) else 0
 
        if default_idx is not None:
            default = wan_interfaces[default_idx]
            backups = [
                w for i, w in enumerate(wan_interfaces) if i != default_idx
            ]
            backups.sort(key=_prio_key)
            ordered = [default] + backups
        else:
            ordered = sorted(wan_interfaces, key=_prio_key)
 
        for position, wan in enumerate(ordered):
            if position == 0 and (wan.get("defaultgw") or default_idx is None):
                wan["role_label"] = "Default connection"
                wan["role_index"] = 0
            else:
                idx = position if default_idx is None else position
                wan["role_label"] = f"Backup connection {idx}"
                wan["role_index"] = idx
        wan_interfaces = ordered
 
        # ---------- New-client detection (unchanged) ----------
        previous_clients = self.data.get("clients", []) if self.data else []
        previous_macs = {
            str(c.get("mac") or "").lower()
            for c in previous_clients
            if c.get("mac")
        }
        current_macs = {
            str(c.get("mac") or "").lower() for c in clients if c.get("mac")
        }
        new_macs = current_macs - previous_macs
 
        # ---------- O(1) lookup indexes ----------
        # Sensors / device trackers / switches all need to find "their"
        # row (by MAC for clients, by id for WANs, by cid for mesh
        # nodes) inside every coordinator tick. Without an index each
        # entity walks the full list every tick — on a network with
        # N clients and N entities per client this is O(N²) per tick.
        # Building the index once here and re-using it from the
        # entity-base lookup properties makes that O(N).
        #
        # Indexes are built defensively (skip non-dicts, skip rows
        # missing the key) so a single malformed row from the router
        # can't take down the whole index.
        clients_by_mac: dict[str, dict[str, Any]] = {}
        for c in clients:
            if not isinstance(c, dict):
                continue
            mac = str(c.get("mac") or "").lower()
            if mac:
                clients_by_mac[mac] = c

        wan_by_id: dict[str, dict[str, Any]] = {}
        for w in wan_interfaces:
            if not isinstance(w, dict):
                continue
            wan_id = w.get("id")
            if wan_id:
                wan_by_id[str(wan_id)] = w

        mesh_nodes_by_cid: dict[str, dict[str, Any]] = {}
        for n in mesh_nodes:
            if not isinstance(n, dict):
                continue
            cid = n.get("cid") or n.get("id")
            if cid:
                mesh_nodes_by_cid[str(cid)] = n

        # Last, so a log scan runs in the pause before the next poll.
        if crypto_maps_read:
            self._schedule_ipsec_diagnostics(bool(crypto_maps))

        return {
            "system": merged_system,
            "traffic_stats": traffic_stats,
            "interfaces": interfaces,
            "wifi": wifi,
            "wifi_passwords": wifi_passwords,
            "wireguard": wireguard,
            "vpn_tunnels": vpn_tunnels,
            "clients": clients,
            "clients_by_mac": clients_by_mac,
            "wan_status": wan_status,
            "wan_interfaces": wan_interfaces,
            "wan_by_id": wan_by_id,
            "mesh_nodes": mesh_nodes,
            "mesh_nodes_by_cid": mesh_nodes_by_cid,
            "interface_stats": interface_stats,
            "client_stats": client_stats,
            "ndns": ndns_info,
            "host_policies": host_policies,
            "traffic_shapes": traffic_shapes,
            "lte_data_usage": lte_data_usage,
            "lte_sim_slots": lte_sim_slots,
            # The client's latest answer, not the stage-1 value: a toggle
            # that finished while this tick ran has already updated it, and
            # a failed poll falls back to the last good answer.
            "sstp_server": sstp_server,
            "port_forwards": (
                self.client.port_forwards_cache
                if self.client.port_forwards_cache is not None
                else port_forwards
            ),
            "usb_storage": usb_storage,
            "port_info": port_info,
            "mesh_usb": mesh_usb,
            "crypto_maps": crypto_maps,
            "dns_proxy": dns_proxy,
            "ipsec_diagnostics": self._ipsec_diagnostics,
            "new_clients": new_macs,
        }


class KeeneticPingCoordinator(DataUpdateCoordinator[dict[str, bool]]):
    """Coordinator for ICMP ping-based presence detection of tracked clients.
    
    Uses real ICMP ping (like Home Assistant's Ping integration) instead of
    router API to detect if a device is actually connected to the network.
    """

    # Ping configuration
    PING_COUNT = 1          # Gönderilecek ping sayısı (hızlı döngü için 1 yeterli)
    PING_TIMEOUT = 1        # Her ping için timeout (saniye)
    PING_PRIVILEGED = False # Unprivileged mode (root gerektirmez)

    @staticmethod
    def _is_valid_ip(ip: Any) -> bool:
        """Is this a usable IPv4 address for presence pinging?

        A client that has left the network often shows up in the router
        API with an IP of "0.0.0.0", an empty string, or None. Pinging
        any of these is meaningless at best and produces *false positive*
        "alive" results at worst (0.0.0.0 can resolve to the local host
        on some Linux kernels, which icmplib then reports as reachable —
        flipping the device tracker back to "home" even though the phone
        is actually miles away). Centralising the check in one place
        prevents stale addresses from leaking into the ping loop.
        """
        if ip is None:
            return False
        s = str(ip).strip()
        if not s:
            return False
        if s in ("0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0"):
            return False
        # Reject obviously malformed values without pulling in ipaddress
        # on the hot path — we only need to catch the common router
        # placeholders.
        if s.startswith("0."):
            return False
        return True

    def __init__(
        self,
        hass: HomeAssistant,
        client: KeeneticClient,
        tracked_clients: list[dict[str, str]],
        interval: int | None = None,
    ) -> None:
        """Initialize the ping coordinator.
        
        Args:
            hass: Home Assistant instance
            client: Keenetic API client (used for IP updates from router)
            tracked_clients: List of dicts with 'mac', 'ip', 'name' keys
            interval: Ping refresh interval in seconds. Defaults to
                DEFAULT_PING_INTERVAL when not provided. Can be reconfigured
                from the integration's options flow.
        """
        if interval is None or interval <= 0:
            interval = DEFAULT_PING_INTERVAL
        super().__init__(
            hass,
            _LOGGER,
            name="keenetic_router_pro_ping",
            update_interval=timedelta(seconds=interval),
        )
        self.client = client
        self._tracked_clients = tracked_clients
        self._privileged: bool | None = None  # Will be determined on first ping

        # MAC -> IP mapping (güncellenebilir)
        self._mac_to_ip: dict[str, str] = {}
        for c in tracked_clients:
            # Defensive: handle both dict and plain string (MAC) formats
            if isinstance(c, dict):
                mac = str(c.get("mac") or "").lower()
                ip = str(c.get("ip") or "")
            else:
                mac = str(c).lower()
                ip = ""
            if mac and self._is_valid_ip(ip):
                self._mac_to_ip[mac] = ip

    def update_tracked_clients(self, tracked_clients: list[dict[str, str]]) -> None:
        """Update the list of tracked clients."""
        self._tracked_clients = tracked_clients
        self._mac_to_ip = {}
        for c in tracked_clients:
            if isinstance(c, dict):
                mac = str(c.get("mac") or "").lower()
                ip = str(c.get("ip") or "")
            else:
                mac = str(c).lower()
                ip = ""
            if mac and self._is_valid_ip(ip):
                self._mac_to_ip[mac] = ip

    def update_client_ip(self, mac: str, ip: str) -> None:
        """Update IP address for a specific client (dynamic IP support).

        Invalid/placeholder addresses like "0.0.0.0" or empty strings
        are rejected *and* remove any previously-cached IP for this
        MAC. Rationale: when a client leaves the network the router
        first reports the stale last-known IP for ~30s and then resets
        it to 0.0.0.0. Without this cleanup, the ping loop would either
        keep pinging the stale address (false negative) or ping
        0.0.0.0 which some kernels happily answer (false positive —
        the device tracker flips back to "home" from kilometres away).
        Dropping the MAC from the ping map causes `_async_update_data`
        to report False for this client until a new valid lease shows
        up, which matches the user's expectation.
        """
        mac_lower = mac.lower()
        if self._is_valid_ip(ip):
            self._mac_to_ip[mac_lower] = str(ip).strip()
        else:
            # Remove stale entry so the ping loop stops reporting on it.
            self._mac_to_ip.pop(mac_lower, None)

    def get_tracked_macs(self) -> set[str]:
        """Return set of tracked MAC addresses."""
        result = set()
        for c in self._tracked_clients:
            if isinstance(c, dict):
                mac = str(c.get("mac") or "").lower()
            else:
                mac = str(c).lower()
            if mac:
                result.add(mac)
        return result

    def get_client_info(self, mac: str) -> dict[str, str] | None:
        """Get client info by MAC address."""
        mac_lower = mac.lower()
        for c in self._tracked_clients:
            if isinstance(c, dict):
                if str(c.get("mac") or "").lower() == mac_lower:
                    return c
            else:
                if str(c).lower() == mac_lower:
                    return {"mac": str(c).lower(), "ip": "", "name": ""}
        return None

    async def _async_ping_host(self, ip: str) -> bool:
        """Ping a single host using ICMP.
        
        Returns True if host is alive, False otherwise.
        """
        # Belt-and-braces: even if a caller somehow slips a placeholder
        # address past the map-level validation, refuse to actually
        # send ICMP to it. icmplib will happily "ping" 0.0.0.0 on some
        # kernels and report the host as alive, which is exactly the
        # false-positive that made device_tracker flip back to "home"
        # after the router cleared the client's lease.
        if not self._is_valid_ip(ip):
            _LOGGER.debug("Refusing to ping invalid address %r", ip)
            return False

        if not ICMPLIB_AVAILABLE:
            _LOGGER.warning("icmplib not available, cannot ping %s", ip)
            return False

        try:
            # İlk denemede privileged mode'u belirle
            if self._privileged is None:
                self._privileged = self.PING_PRIVILEGED

            # Gerçek ICMP ping gönder
            result = await async_ping(
                ip,
                count=self.PING_COUNT,
                timeout=self.PING_TIMEOUT,
                privileged=self._privileged,
            )

            is_alive = result.is_alive
            _LOGGER.debug(
                "Ping %s: alive=%s, packets_sent=%d, packets_received=%d, avg_rtt=%.2fms",
                ip,
                is_alive,
                result.packets_sent,
                result.packets_received,
                result.avg_rtt if result.avg_rtt else 0,
            )
            return is_alive

        except SocketPermissionError:
            # Unprivileged mode çalışmadıysa privileged dene
            if not self._privileged:
                _LOGGER.info(
                    "Unprivileged ICMP ping failed, trying privileged mode for %s", ip
                )
                self._privileged = True
                return await self._async_ping_host(ip)
            _LOGGER.error(
                "ICMP ping requires root privileges. "
                "Run Home Assistant as root or enable unprivileged ping: "
                "sudo sysctl -w net.ipv4.ping_group_range='0 2147483647'"
            )
            return False

        except BaseException as err:
            # asyncio.CancelledError Python 3.8+'da BaseException'dan türer,
            # bu yüzden normal Exception bloğu onu yakalamaz.
            if isinstance(err, asyncio.CancelledError):
                _LOGGER.debug("Ping to %s was cancelled", ip)
                return False
            _LOGGER.debug("Ping to %s failed: %s", ip, err)
            return False

    async def _async_update_data(self) -> dict[str, bool]:
        """Ping all tracked clients using ICMP and return their status.
        
        Returns:
            Dict mapping MAC addresses to their connected status (True/False)
        """
        # Every tracked MAC must appear in the result, even if we have
        # no valid IP for it right now — otherwise the device_tracker
        # entity keeps showing its last (stale) state forever. MACs
        # without a usable address are explicitly reported as False so
        # the tracker correctly flips to "not_home".
        tracked_macs = self.get_tracked_macs()
        mac_status: dict[str, bool] = {mac: False for mac in tracked_macs}

        if not self._mac_to_ip:
            _LOGGER.debug("No IP addresses to ping")
            return mac_status

        if not ICMPLIB_AVAILABLE:
            _LOGGER.error("icmplib not installed, ping tracking disabled")
            return mac_status

        # Tüm ping'leri paralel olarak çalıştır
        tasks = []
        macs = []

        for mac, ip in self._mac_to_ip.items():
            if not self._is_valid_ip(ip):
                # Paranoid: validation happens on write, but double-check
                # on read in case something mutated the map out-of-band.
                continue
            tasks.append(self._async_ping_host(ip))
            macs.append(mac)

        # Tüm ping'leri bekle
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Sonuçları MAC adresine göre eşle
        for mac, result in zip(macs, results):
            if isinstance(result, BaseException):
                _LOGGER.debug("Ping exception for %s: %s", mac, result)
                mac_status[mac] = False
            else:
                mac_status[mac] = bool(result)

        _LOGGER.debug("ICMP Ping results: %s", mac_status)

        return mac_status
