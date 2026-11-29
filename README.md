# NodeOwl

Self-hosted monitoring and management for servers, VPS instances, and remote computers.

**Status:** Early planning. There is no runnable release yet.

NodeOwl is designed around one controller, running on Linux or Windows, and lightweight agents on the machines it manages. The controller collects telemetry and presents fleet health, software inventory, and network events in one web dashboard.

## Planned capabilities

- **Node health:** availability, last check-in, and CPU, memory, and disk usage.
- **Software inventory:** installed packages and applications, including version changes.
- **Firewall visibility and management:** inspect active rules first; add rule editing later with a preview, an audit trail, and rollback.
- **Network event monitoring:** passively detect patterns consistent with inbound port scanning on managed nodes using local firewall and network events. Alerts show what was observed, not who was responsible.

## First milestone

Connect a Linux agent to the controller, display its health and last check-in, and surface suspected inbound scans from firewall logs. Start in read-only mode before adding remote firewall changes.
