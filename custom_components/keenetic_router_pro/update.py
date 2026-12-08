"""Firmware update platform for Keenetic Router Pro."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from homeassistant.components.update import (
    UpdateDeviceClass,
    UpdateEntity,
    UpdateEntityFeature,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.restore_state import RestoredExtraData

from .api import KeeneticClient
from .const import DOMAIN, DATA_CLIENT, DATA_COORDINATOR
from .coordinator import KeeneticCoordinator
from .entity import ControllerEntity, MeshEntity

_LOGGER = logging.getLogger(__name__)

KEENETIC_RELEASE_NOTES_URL = "https://help.keenetic.com/hc/en-us/categories/360000400920-KeeneticOS-Release-Notes"


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Keenetic Router Pro update entities."""
    data = hass.data[DOMAIN][entry.entry_id]
    coordinator: KeeneticCoordinator = data[DATA_COORDINATOR]
    client: KeeneticClient = data[DATA_CLIENT]

    entities: list[UpdateEntity] = [
        KeeneticFirmwareUpdate(coordinator, entry, client),
    ]

    # Mesh node firmware update entities
    mesh_nodes = coordinator.data.get("mesh_nodes", [])
    for node in mesh_nodes:
        node_cid = node.get("cid") or node.get("id")
        if node_cid:
            entities.append(
                KeeneticMeshFirmwareUpdate(coordinator, entry, node_cid, client)
            )

    async_add_entities(entities)


_ATTR_SKIPPED_VERSION = "skipped_version"


class _KeptSkip:
    """Keep the firmware version the user skipped until they un-skip it.

    Home Assistant keeps a skip only while the offered version stays
    the same. One state write with another offer drops it, for example
    when the router answered the update check with an error, or a mesh
    node briefly stopped reporting ``fw-available``. A restart or reload
    while the entity was unavailable loses it too, because an
    unavailable state is saved without attributes. Either way the
    skipped update came back.

    So the entity keeps its own copy in its restore data and, whenever
    the router offers that version again, skips it again through
    ``UpdateEntity.async_skip``. The copy goes when the user clears the
    skip, skips another version, or installs the skipped one. Any other
    version is offered as usual.
    """

    _kept_skip: str | None = None
    # Home Assistant's own skip as of the last state write.
    _ha_skip: str | None = None
    _reapply_task: asyncio.Task | None = None

    @property
    def extra_restore_state_data(self) -> RestoredExtraData:
        return RestoredExtraData({"kept_skip": self._kept_skip})

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        extra = await self.async_get_last_extra_data()
        kept = extra.as_dict().get("kept_skip") if extra is not None else None
        self._kept_skip = kept if isinstance(kept, str) else None
        # UpdateEntity restored its own skip from this same saved state.
        last = await self.async_get_last_state()
        restored = last.attributes.get(_ATTR_SKIPPED_VERSION) if last else None
        self._ha_skip = restored if isinstance(restored, str) else None

    async def async_will_remove_from_hass(self) -> None:
        if self._reapply_task is not None:
            self._reapply_task.cancel()
        await super().async_will_remove_from_hass()

    def _skip_to_reapply(self) -> str | None:
        """The kept skip, when the router offers that version again."""
        kept = self._kept_skip
        if kept is None or self._ha_skip is not None or not self.available:
            return None
        installed = self.installed_version
        if installed is None or installed == kept or self.latest_version != kept:
            return None
        return kept

    def _async_write_ha_state(self) -> None:
        if self._skip_to_reapply() is not None:
            # Write once with the skip in place, rather than announce
            # the skipped update and hide it again a moment later.
            if self._reapply_task is None or self._reapply_task.done():
                self._reapply_task = self.hass.async_create_task(
                    self._async_reapply_skip()
                )
            return
        super()._async_write_ha_state()
        self._remember_skip()

    async def _async_reapply_skip(self) -> None:
        kept = self._skip_to_reapply()
        if kept is None:
            # The offer changed in the meantime: write it as it is.
            self.async_write_ha_state()
            return
        self._ha_skip = kept
        try:
            await self.async_skip()
        except HomeAssistantError:
            # Not skippable after all; forget it rather than retry.
            self._ha_skip = self._kept_skip = None
            self.async_write_ha_state()

    def _remember_skip(self) -> None:
        """Follow Home Assistant's skip after each state write."""
        state = self.hass.states.get(self.entity_id) if self.entity_id else None
        if state is None or state.state == STATE_UNAVAILABLE:
            # Written without attributes: the skip is unchanged.
            return
        skipped = state.attributes.get(_ATTR_SKIPPED_VERSION)
        before, self._ha_skip = self._ha_skip, skipped
        if skipped is not None:
            self._kept_skip = skipped
            return
        kept = self._kept_skip
        if kept is None:
            return
        if self.installed_version == kept:
            # The skipped version is installed now.
            self._kept_skip = None
        elif before is not None and self.latest_version == kept:
            # Cleared while the same version is still offered. Home
            # Assistant only does that when the user asks for it.
            self._kept_skip = None


class KeeneticFirmwareUpdate(_KeptSkip, ControllerEntity, UpdateEntity):
    """Firmware update entity for the main Keenetic router."""

    _attr_has_entity_name = True
    _attr_translation_key = "firmware_update"
    _attr_device_class = UpdateDeviceClass.FIRMWARE
    _attr_supported_features = (
        UpdateEntityFeature.INSTALL
        | UpdateEntityFeature.PROGRESS
        | UpdateEntityFeature.RELEASE_NOTES
    )

    def __init__(
        self,
        coordinator: KeeneticCoordinator,
        entry: ConfigEntry,
        client: KeeneticClient,
    ) -> None:
        ControllerEntity.__init__(self, coordinator, entry.entry_id, entry.title)
        self._client = client
        self._update_progress: int | None = None

    @property
    def unique_id(self) -> str:
        return f"{self._entry_id}_firmware_update"

    @property
    def installed_version(self) -> str | None:
        """Return the current firmware version."""
        system = self.coordinator.data.get("system", {}) or {}
        return system.get("title") or system.get("release")

    @property
    def latest_version(self) -> str | None:
        """Return the latest available firmware version."""
        system = self.coordinator.data.get("system", {}) or {}
        if not system.get("fw-update-known", True):
            # No update check has succeeded for this firmware yet. Say
            # "unknown": answering with the installed version would make
            # Home Assistant forget an update the user chose to skip.
            return None
        available = system.get("fw-available") or system.get("release-available")
        current = system.get("title") or system.get("release")

        # Show update if router reports one available, regardless of channel
        if (
            available
            and current
            and available != current
            and system.get("fw-update-available", True)
        ):
            # HA's UpdateEntity uses AwesomeVersion comparison (latest > installed).
            # When switching channels (e.g. dev→stable), the available version
            # may be numerically lower. Append a suffix to bypass version comparison.
            try:
                from awesomeversion import AwesomeVersion
                if AwesomeVersion(available) < AwesomeVersion(current):
                    return f"{available} (channel switch)"
            except Exception:
                pass
            return available

        # No update available → return current so HA shows "up to date"
        return current

    @property
    def in_progress(self) -> bool | int:
        """Return update progress."""
        if self._update_progress is not None:
            return self._update_progress
        return False

    @property
    def release_url(self) -> str | None:
        """Return the release notes URL."""
        return KEENETIC_RELEASE_NOTES_URL

    async def async_release_notes(self) -> str | None:
        """Return release notes for the latest version."""
        system = self.coordinator.data.get("system", {}) or {}
        available = system.get("fw-available") or system.get("release-available")
        current = system.get("title") or system.get("release")
        model = self._model_name or "Keenetic"
        channel = system.get("fw-update-sandbox", "stable")

        if available and current and available != current:
            notes = (
                f"**{model}** firmware update available\n\n"
                f"- Current: `{current}`\n"
                f"- Available: `{available}`\n"
                f"- Channel: {channel}\n\n"
            )
            if channel and channel != "stable":
                notes += f"⚠️ This is a **{channel}** release.\n\n"
            notes += (
                f"Visit [Keenetic Release Notes]({KEENETIC_RELEASE_NOTES_URL}) "
                f"for detailed changelog."
            )
            return notes
        return None

    async def async_install(
        self,
        version: str | None,
        backup: bool,
        **kwargs: Any,
    ) -> None:
        """Install the firmware update."""
        _LOGGER.info("Starting firmware update for Keenetic router")

        try:
            self._update_progress = 0
            self.async_write_ha_state()

            result = await self._client.async_start_firmware_update()

            if not result:
                self._update_progress = None
                self.async_write_ha_state()
                raise HomeAssistantError("Router did not accept the update command")

            import asyncio

            # Try to get initial progress to detect if endpoint is available
            progress_supported = False
            try:
                initial = await self._client.async_get_update_progress()
                progress_supported = bool(initial and initial.get("in_progress"))
            except Exception:
                pass

            if progress_supported:
                # Poll progress until complete or timeout
                for _ in range(120):  # ~4 min max polling
                    await asyncio.sleep(2)
                    try:
                        progress = await self._client.async_get_update_progress()
                    except Exception:
                        # Connection lost — router is likely rebooting
                        self._update_progress = 95
                        self.async_write_ha_state()
                        break

                    if not progress.get("in_progress", False):
                        break

                    percent = progress.get("progress_percent", 0)
                    if isinstance(percent, (int, float)) and 0 <= percent <= 100:
                        self._update_progress = int(percent)
                        self.async_write_ha_state()
            else:
                # No progress endpoint — wait for router to reboot
                _LOGGER.info(
                    "Update progress not available on this router, "
                    "waiting for reboot"
                )
                self._update_progress = 50
                self.async_write_ha_state()

                # Wait until connection is lost (router rebooting)
                for _ in range(60):  # ~2 min to start reboot
                    await asyncio.sleep(2)
                    try:
                        await self._client.async_get_system_info()
                    except Exception:
                        # Connection lost — router is rebooting
                        self._update_progress = 90
                        self.async_write_ha_state()
                        break

        except HomeAssistantError:
            raise
        except Exception as err:
            _LOGGER.error("Firmware update failed: %s", err)
            raise HomeAssistantError(f"Firmware update failed: {err}") from err
        finally:
            self._update_progress = None
            self.async_write_ha_state()

        # Refresh coordinator to pick up new version
        self._client.invalidate_firmware_check()
        await self.coordinator.async_request_refresh()


class KeeneticMeshFirmwareUpdate(_KeptSkip, MeshEntity, UpdateEntity):
    """Firmware update entity for a Keenetic mesh node."""

    _attr_has_entity_name = True
    _attr_translation_key = "firmware_update"
    _attr_device_class = UpdateDeviceClass.FIRMWARE
    _attr_supported_features = (
        UpdateEntityFeature.INSTALL
        | UpdateEntityFeature.RELEASE_NOTES
    )

    def __init__(
        self,
        coordinator: KeeneticCoordinator,
        entry: ConfigEntry,
        node_cid: str,
        client: KeeneticClient,
    ) -> None:
        MeshEntity.__init__(self, coordinator, entry.entry_id, entry.title, node_cid)
        self._client = client

    @property
    def unique_id(self) -> str:
        safe_cid = self._node_cid.replace("-", "_").replace(":", "_")[:16]
        return f"{safe_cid}_firmware_update_v2"

    @property
    def installed_version(self) -> str | None:
        """Return the current firmware version of the mesh node."""
        node = self._node
        if not node:
            return None
        return node.get("firmware")

    @property
    def latest_version(self) -> str | None:
        """Return the latest available firmware for the mesh node."""
        node = self._node
        if not node:
            return None
        available = node.get("firmware_available")
        current = node.get("firmware")

        if available and current and available != current:
            # HA's UpdateEntity uses AwesomeVersion comparison (latest > installed).
            # When switching channels (e.g. dev→stable), the available version
            # may be numerically lower. Append a suffix to bypass version comparison
            # and fall back to HA's != check.
            try:
                from awesomeversion import AwesomeVersion
                if AwesomeVersion(available) < AwesomeVersion(current):
                    return f"{available} (channel switch)"
            except Exception:
                pass
            return available
        return current

    @property
    def release_url(self) -> str | None:
        """Return the release notes URL."""
        return KEENETIC_RELEASE_NOTES_URL

    async def async_release_notes(self) -> str | None:
        """Return release notes for the latest version."""
        node = self._node
        if not node:
            return None
        available = node.get("firmware_available")
        current = node.get("firmware")
        name = node.get("name") or node.get("model") or self._node_cid

        if available and current and available != current:
            return (
                f"**{name}** firmware update available\n\n"
                f"- Current: `{current}`\n"
                f"- Available: `{available}`\n\n"
                f"Update is managed by the controller router.\n\n"
                f"Visit [Keenetic Release Notes]({KEENETIC_RELEASE_NOTES_URL}) "
                f"for detailed changelog."
            )
        return None

    async def async_install(
        self,
        version: str | None,
        backup: bool,
        **kwargs: Any,
    ) -> None:
        """Install firmware update for this mesh node via direct connection."""
        node = self._node
        node_name = (node.get("name") or self._node_cid) if node else self._node_cid
        node_ip = node.get("ip") if node else None

        if not node_ip:
            raise HomeAssistantError(
                f"Cannot update {node_name}: node IP address not available. "
                f"Is the node online?"
            )

        _LOGGER.info(
            "Starting firmware update for mesh node %s (%s)", node_name, node_ip
        )

        try:
            result = await self._client.async_start_node_firmware_update(
                node_ip=node_ip,
                node_name=node_name,
            )

            if not result:
                raise HomeAssistantError(
                    f"Node {node_name} did not accept the update command"
                )

            import asyncio

            _LOGGER.info(
                "Update started on %s, waiting for node to reboot", node_name
            )
            await asyncio.sleep(10)

            # Wait until node reports updated firmware or timeout
            for _ in range(90):  # ~3 min
                await asyncio.sleep(2)
                try:
                    await self.coordinator.async_request_refresh()
                    updated_node = self._node
                    if updated_node:
                        new_fw = updated_node.get("firmware")
                        avail = updated_node.get("firmware_available")
                        if new_fw and avail and new_fw == avail:
                            _LOGGER.info(
                                "Mesh node %s updated to %s", node_name, new_fw
                            )
                            break
                except Exception:
                    pass

        except HomeAssistantError:
            raise
        except Exception as err:
            _LOGGER.error("Mesh firmware update failed for %s: %s", node_name, err)
            raise HomeAssistantError(
                f"Mesh firmware update failed for {node_name}: {err}"
            ) from err

        await self.coordinator.async_request_refresh()
