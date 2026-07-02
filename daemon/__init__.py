"""tollgate-nostrd — remote Nostr control plane for an OpenWrt TollGate router.

Package marker. Submodules:

- :mod:`daemon.cli_types`       — wire types (CLIMessage / CLIResponse) + seams.
- :mod:`daemon.nostr_event`     — Schnorr/BIP-340 event signing (adapted contextvm).
- :mod:`daemon.telemetry`       — periodic ``kind:31998 d=tollgate-telemetry`` (NTD-2).
- :mod:`daemon.service_commands`— start/stop/restart/logs via init.d (NTD-2).

NTD-1 (``nostr_client``, ``unix_socket_bridge``, ``command_router``, ``config``,
``whitelist``, ``main``) is not yet implemented; NTD-2 modules depend on those via
the Protocols in :mod:`daemon.cli_types` and are fully testable with fakes.
"""

__all__ = ["cli_types", "nostr_event", "telemetry", "service_commands"]
