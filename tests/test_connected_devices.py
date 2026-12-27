"""Run with python -m unittest discover -s tests in a Home Assistant environment."""

from types import SimpleNamespace
import unittest

from custom_components.keenetic_router_pro.api import KeeneticClient
from custom_components.keenetic_router_pro.const import DATA_COORDINATOR, DOMAIN
from custom_components.keenetic_router_pro.diagnostics import (
    async_get_config_entry_diagnostics,
)
from custom_components.keenetic_router_pro.sensor.clients import (
    KeeneticConnectedClientsSensor,
)


class ConnectedDevicesTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = KeeneticClient("router.example", "user", "password")
        self.coordinator = SimpleNamespace(data={})
        self.entry = SimpleNamespace(
            entry_id="test", title="Router", version=1, domain=DOMAIN,
            source="user", data={}, options={},
        )
        self.sensor = KeeneticConnectedClientsSensor(self.coordinator, self.entry)

    async def update(self, clients):
        stats = await self.client.async_get_client_stats(clients)
        self.coordinator.data = {"client_stats": stats}
        return self.sensor.extra_state_attributes["connected_devices"]

    async def test_list_matches_count_and_uses_same_filter(self):
        devices = await self.update([
            {"active": True, "name": "  Tablet  ", "ip": "192.0.2.3"},
            {"active": False, "link": "up", "hostname": "laptop", "ip": "192.0.2.2"},
            {"active": False, "link": "down", "name": "Offline"},
            {"active": True, "system-mode": "extender"},
            {"link": "up", "system-mode": "repeater"},
        ])
        self.assertEqual(self.sensor.native_value, 2)
        self.assertEqual(devices, [
            {"name": "laptop", "ip": "192.0.2.2"},
            {"name": "Tablet", "ip": "192.0.2.3"},
        ])
        self.assertEqual(await self.update([]), [])
        self.assertEqual(self.sensor.native_value, 0)

    async def test_missing_fields_and_stable_order(self):
        clients = [
            {"active": True, "name": "Phone", "ip": "192.0.2.4"},
            {"active": True, "name": "Phone", "ip": "192.0.2.1"},
            {"active": True, "ip": "192.0.2.5"},
            {"active": True, "mac": "02:00:00:00:00:01"},
        ]
        devices = await self.update(clients)
        self.assertEqual(devices, [
            {"name": "02:00:00:00:00:01", "ip": ""},
            {"name": "192.0.2.5", "ip": "192.0.2.5"},
            {"name": "Phone", "ip": "192.0.2.1"},
            {"name": "Phone", "ip": "192.0.2.4"},
        ])
        self.assertEqual(await self.update(clients[::-1]), devices)

    async def test_privacy(self):
        await self.update([{"active": True, "name": "Laptop", "ip": "192.0.2.2"}])
        self.assertIn("connected_devices", self.sensor._unrecorded_attributes)
        hass = SimpleNamespace(data={
            DOMAIN: {self.entry.entry_id: {DATA_COORDINATOR: self.coordinator}}
        })
        result = await async_get_config_entry_diagnostics(hass, self.entry)
        stats = result["coordinator_data"]["client_stats"]
        self.assertEqual(stats["connected_devices"], "**REDACTED**")
        self.assertEqual(stats["connected"], 1)
        self.assertEqual(self.sensor.extra_state_attributes["connected_devices"], [
            {"name": "Laptop", "ip": "192.0.2.2"}
        ])
