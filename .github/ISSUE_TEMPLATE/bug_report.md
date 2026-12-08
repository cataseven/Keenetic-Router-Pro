---
name: Bug report
about: Create a report to help us improve the integration
title: " "
labels: Bug

---

## Configuration & Security Check
**Before submitting, please confirm you have checked the following:**

- [ ] **1. Web Management:** I confirm that the Web management interface is enabled on the router.
- [ ] **2. Connection:** Host is the router's LAN address (or its KeenDNS name) and Port is its web port (80, or 443 with SSL for KeenDNS). I do not use the old 100 → 79 forwarding rule.

---

## System Information
- **Router Model:** [e.g. Keenetic Hero DSL, Viva, Giga...]
- **Keenetic OS Version:** [e.g. 4.1.2]

---

## Describe the bug
Type your description here...

## To Reproduce
Steps to reproduce the behavior:
1. Go to '...'
2. Click on '....'
3. Scroll down to '....'
4. See error

## Expected behavior
A clear and concise description of what you expected to happen.

## Debug Log
<details>
  <summary>Click to expand logs</summary>

  ```yaml
  logger:
    default: warning
    logs:
      custom_components.keenetic_router_pro: debug
