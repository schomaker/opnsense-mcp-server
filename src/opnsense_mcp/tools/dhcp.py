"""DHCP lease, dnsmasq host reservation, and range management tools."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from fastmcp import Context

from opnsense_mcp.server import get_api, get_config_cache, mcp

_DNSMASQ_HOST_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_DNSMASQ_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def _valid_dnsmasq_reservation(
    hostname: str,
    ip_address: str,
    mac_address: str,
) -> str | None:
    """Return a validation error for an IPv4 dnsmasq reservation, if any."""
    if not _DNSMASQ_HOST_RE.fullmatch(hostname):
        return "hostname must be a single DNS label (letters, digits, and hyphens)"
    try:
        parsed_ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return "ip_address must be a valid IPv4 address"
    if not isinstance(parsed_ip, ipaddress.IPv4Address):
        return "ip_address must be an IPv4 address"
    if not _DNSMASQ_MAC_RE.fullmatch(mac_address):
        return "mac_address must be a six-byte colon-separated MAC address"
    return None


def _field_values(value: Any) -> set[str]:
    """Normalize OPNsense's scalar or list-like host fields for conflict checks."""
    if value is None:
        return set()
    if isinstance(value, list):
        parts = [str(item) for item in value]
    else:
        parts = re.split(r"[,\s]+", str(value))
    return {part.strip().casefold() for part in parts if part.strip()}


async def _dnsmasq_conflict(
    api: Any,
    *,
    ip_address: str | None = None,
    mac_address: str | None = None,
    hostname: str | None = None,
    exclude_uuid: str = "",
    allowed_lease_macs: set[str] | None = None,
) -> str | None:
    """Check all configured hosts and current leases before reserving an address."""
    host_result = await api.post(
        "dnsmasq.settings.search_host",
        {"current": 1, "rowCount": 500, "searchPhrase": ""},
    )
    hosts = host_result.get("rows")
    total = host_result.get("rowCount", len(hosts) if isinstance(hosts, list) else 0)
    if not isinstance(hosts, list) or int(total) > len(hosts):
        return "cannot verify conflicts: dnsmasq host list is incomplete"

    target_ip = ip_address.casefold() if ip_address else None
    target_mac = mac_address.casefold() if mac_address else None
    allowed_macs = {value.casefold() for value in (allowed_lease_macs or set())}
    if target_mac:
        allowed_macs.add(target_mac)
    target_hostname = hostname.casefold() if hostname else None

    for host in hosts:
        if exclude_uuid and str(host.get("uuid", "")) == exclude_uuid:
            continue
        host_ips = _field_values(host.get("ip"))
        host_macs = _field_values(host.get("hwaddr"))
        host_name = str(host.get("host", "")).casefold()
        if target_ip and target_ip in host_ips:
            return f"IP address {ip_address} is already reserved for {host.get('host', 'another host')}"
        if target_mac and target_mac in host_macs:
            return f"MAC address {mac_address} is already reserved for {host.get('host', 'another host')}"
        if target_hostname and target_hostname == host_name:
            return f"hostname {hostname} is already configured"

    if target_ip:
        lease_result = await api.post(
            "dnsmasq.leases.search",
            {"current": 1, "rowCount": 500, "searchPhrase": ""},
        )
        leases = lease_result.get("rows")
        lease_total = lease_result.get("rowCount", len(leases) if isinstance(leases, list) else 0)
        if not isinstance(leases, list) or int(lease_total) > len(leases):
            return "cannot verify conflicts: dnsmasq lease list is incomplete"
        for lease in leases:
            lease_ip = str(lease.get("address", lease.get("ip", ""))).casefold()
            observed_mac = str(lease.get("hwaddr", lease.get("mac", ""))).casefold()
            if lease_ip == target_ip and observed_mac not in allowed_macs:
                return f"IP address {ip_address} currently has an active lease for a different device"

    return None


@mcp.tool()
async def opn_list_dhcp_leases(ctx: Context) -> dict[str, Any]:
    """List current DHCPv4 leases from the ISC DHCP server (legacy).

    Use this when the OPNsense instance uses the ISC DHCP plugin (os-isc-dhcp).
    ISC DHCP is legacy and being phased out — most 26.x instances use dnsmasq or Kea.
    Use opn_scan_config first to check which DHCP backend is active.
    Returns: dict with DHCP lease entries including address, mac, and
    hostname fields. (If the API answers with a bare array, it arrives
    wrapped in the 'rows'/'rowCount' envelope.)
    """
    api = get_api(ctx)
    return await api.get("dhcpv4.leases.search")


@mcp.tool()
async def opn_list_kea_leases(
    ctx: Context,
    search: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """List current DHCPv4 leases from the Kea DHCP server.

    Use this when the OPNsense instance uses Kea for DHCP (available since 24.7).
    Kea is the modern replacement for ISC DHCP, recommended for HA setups.
    Use opn_scan_config first to check which DHCP backend is active.
    Returns: dict with 'rows' (list of leases) and 'rowCount' (total).
    """
    api = get_api(ctx)
    return await api.post(
        "kea.leases4.search",
        {"current": 1, "rowCount": min(limit, 500), "searchPhrase": search},
    )


@mcp.tool()
async def opn_list_dnsmasq_leases(
    ctx: Context,
    search: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """List current DHCPv4 and DHCPv6 leases from the dnsmasq DNS/DHCP server.

    Use this when the OPNsense instance uses dnsmasq for DHCP (default in 26.x).
    dnsmasq is a lightweight combined DNS/DHCP server that handles both
    DHCPv4 and DHCPv6. IPv6 leases appear alongside IPv4 leases in the results.
    Use opn_scan_config first to check which DHCP backend is active.
    Returns: dict with 'rows' (list of leases) and 'rowCount' (total).
    """
    api = get_api(ctx)
    return await api.post(
        "dnsmasq.leases.search",
        {"current": 1, "rowCount": min(limit, 500), "searchPhrase": search},
    )


# --- Dnsmasq DHCP Range Management ---


@mcp.tool()
async def opn_list_dnsmasq_hosts(
    ctx: Context,
    search: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """List dnsmasq host overrides and static DHCP reservations.

    Use this to find configured hostnames, IP addresses, and hardware addresses
    before adding or editing a reservation. Entries with both an IP and a client
    identifier or hardware address act as static DHCP reservations.
    Returns: dict with 'rows' and 'rowCount'.
    """
    api = get_api(ctx)
    return await api.post(
        "dnsmasq.settings.search_host",
        {"current": 1, "rowCount": min(limit, 500), "searchPhrase": search},
    )


@mcp.tool()
async def opn_add_dnsmasq_host(
    ctx: Context,
    hostname: str,
    ip_address: str,
    mac_address: str,
    description: str = "",
) -> dict[str, Any]:
    """Create a dnsmasq static IPv4 DHCP reservation for a device.

    Before writing, checks configured host entries and active dnsmasq leases
    for IP, MAC, and hostname conflicts. Changes are applied immediately and
    have no automatic rollback.

    Args:
        hostname: Single host label, without the domain (e.g. 'printer').
        ip_address: IPv4 address to reserve (e.g. '192.168.1.25').
        mac_address: Device MAC address (e.g. 'aa:bb:cc:dd:ee:ff').
        description: Optional note for the reservation.

    Returns: result, UUID, and dnsmasq reconfigure status.
    """
    validation_error = _valid_dnsmasq_reservation(hostname, ip_address, mac_address)
    if validation_error:
        return {"error": validation_error}

    api = get_api(ctx)
    api.require_writes()
    conflict = await _dnsmasq_conflict(
        api,
        ip_address=ip_address,
        mac_address=mac_address,
        hostname=hostname,
    )
    if conflict:
        return {"error": conflict}

    host: dict[str, str] = {
        "host": hostname,
        "ip": ip_address,
        "hwaddr": mac_address.lower(),
        "local": "0",
    }
    if description:
        host["descr"] = description

    result = await api.post("dnsmasq.settings.add_host", {"host": host})
    reconfigure = await api.post("dnsmasq.service.reconfigure")
    get_config_cache(ctx).invalidate()
    return {
        "result": result.get("result", "unknown"),
        "uuid": result.get("uuid", ""),
        "hostname": hostname,
        "ip_address": ip_address,
        "mac_address": mac_address.lower(),
        "reconfigure_status": reconfigure.get("status", "unknown"),
    }


@mcp.tool()
async def opn_update_dnsmasq_host(
    ctx: Context,
    uuid: str,
    hostname: str | None = None,
    ip_address: str | None = None,
    mac_address: str | None = None,
    description: str | None = None,
) -> dict[str, Any]:
    """Update a dnsmasq host override or static DHCP reservation by UUID.

    Only supplied fields are changed. IP, MAC, or hostname changes are checked
    against current reservations and leases. Changes apply immediately and have
    no automatic rollback. Find UUIDs with opn_list_dnsmasq_hosts first.
    """
    if not uuid.strip():
        return {"error": "uuid must not be empty"}
    if hostname is not None and not _DNSMASQ_HOST_RE.fullmatch(hostname):
        return {"error": "hostname must be a single DNS label (letters, digits, and hyphens)"}
    if ip_address is not None:
        try:
            parsed_ip = ipaddress.ip_address(ip_address)
        except ValueError:
            return {"error": "ip_address must be a valid IPv4 address"}
        if not isinstance(parsed_ip, ipaddress.IPv4Address):
            return {"error": "ip_address must be an IPv4 address"}
    if mac_address is not None and not _DNSMASQ_MAC_RE.fullmatch(mac_address):
        return {"error": "mac_address must be a six-byte colon-separated MAC address"}

    host: dict[str, str] = {}
    if hostname is not None:
        host["host"] = hostname
    if ip_address is not None:
        host["ip"] = ip_address
    if mac_address is not None:
        host["hwaddr"] = mac_address.lower()
    if description is not None:
        host["descr"] = description
    if not host:
        return {"error": "at least one field to update must be supplied"}

    api = get_api(ctx)
    api.require_writes()
    if ip_address is not None or mac_address is not None or hostname is not None:
        current_result = await api.get("dnsmasq.settings.get_host", path_suffix=uuid)
        current_host = current_result.get("host", current_result)
        if not isinstance(current_host, dict):
            return {"error": "could not read the existing dnsmasq host entry"}
        current_macs = _field_values(current_host.get("hwaddr"))
        current_ips = _field_values(current_host.get("ip"))
        allowed_lease_macs = set()
        if (
            ip_address is not None
            and ip_address.casefold() in current_ips
            and (mac_address is None or mac_address.casefold() in current_macs)
        ):
            allowed_lease_macs = current_macs
        conflict = await _dnsmasq_conflict(
            api,
            ip_address=ip_address,
            mac_address=mac_address,
            hostname=hostname,
            exclude_uuid=uuid,
            allowed_lease_macs=allowed_lease_macs,
        )
        if conflict:
            return {"error": conflict}

    result = await api.post("dnsmasq.settings.set_host", {"host": host}, path_suffix=uuid)
    reconfigure = await api.post("dnsmasq.service.reconfigure")
    get_config_cache(ctx).invalidate()
    return {
        "result": result.get("result", "unknown"),
        "uuid": uuid,
        "reconfigure_status": reconfigure.get("status", "unknown"),
    }


@mcp.tool()
async def opn_delete_dnsmasq_host(ctx: Context, uuid: str) -> dict[str, Any]:
    """Delete a dnsmasq host override or static DHCP reservation by UUID.

    Deletion applies immediately and has no automatic rollback. Confirm the
    target with opn_list_dnsmasq_hosts before calling.
    Returns: result, UUID, and dnsmasq reconfigure status.
    """
    if not uuid.strip():
        return {"error": "uuid must not be empty"}
    api = get_api(ctx)
    api.require_writes()
    result = await api.post("dnsmasq.settings.del_host", path_suffix=uuid)
    reconfigure = await api.post("dnsmasq.service.reconfigure")
    get_config_cache(ctx).invalidate()
    return {
        "result": result.get("result", "unknown"),
        "uuid": uuid,
        "reconfigure_status": reconfigure.get("status", "unknown"),
    }


@mcp.tool()
async def opn_list_dnsmasq_ranges(
    ctx: Context,
    search: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """List dnsmasq DHCP ranges (both DHCPv4 and DHCPv6 with RA config).

    Use this to see configured DHCP address pools and Router Advertisement
    settings for each interface. Both IPv4 and IPv6 ranges appear in the
    same list.

    Key fields: interface, start_addr, end_addr, prefix_len (IPv6) or
    subnet_mask (IPv4), ra_mode (slaac/ra-stateless/ra-only),
    ra_priority, lease_time, enabled.

    Note: Requires the dnsmasq DNS/DHCP server (os-dnsmasq-dns or built-in).
    Returns: dict with 'rows' (list of ranges) and 'rowCount' (total).
    """
    api = get_api(ctx)
    return await api.post(
        "dnsmasq.settings.search_range",
        {"current": 1, "rowCount": min(limit, 500), "searchPhrase": search},
    )


@mcp.tool()
async def opn_add_dnsmasq_range(
    ctx: Context,
    interface: str,
    start_addr: str,
    end_addr: str,
    prefix_len: str = "",
    ra_mode: str = "",
    lease_time: str = "24h",
    description: str = "",
) -> dict[str, Any]:
    """Create a new dnsmasq DHCP range and apply the configuration.

    Use this to add DHCPv4 or DHCPv6 address ranges with optional Router
    Advertisement (RA) configuration.

    Args:
        interface: Network interface name (e.g. 'lan', 'opt1', 'opt2').
        start_addr: Start of address range. IPv4: '192.168.1.100'.
                    IPv6: uses suffix notation — '::100' (OPNsense auto-prepends
                    the delegated prefix from the interface config).
        end_addr: End of address range. IPv4: '192.168.1.200'. IPv6: '::200'.
        prefix_len: IPv6 prefix length (e.g. '64'). Include this for IPv6 ranges,
                    omit for IPv4 ranges.
        ra_mode: Router Advertisement mode for IPv6. Options:
                 - 'slaac' — clients use SLAAC (stateless autoconfiguration)
                 - 'ra-stateless' — RA + stateless DHCPv6 (DNS via DHCP)
                 - 'ra-only' — RA only, no DHCPv6 address assignment
                 Omit for IPv4 ranges.
        lease_time: Lease duration (e.g. '24h', '1h', '12h'). Default: '24h'.
        description: Optional description for this range.

    NOTE: Only one RA daemon should run per interface. Do not configure both
    dnsmasq RA and radvd on the same interface.

    NOTE: After creation, the service is automatically reconfigured. Changes
    take effect immediately.

    Note: Requires the dnsmasq DNS/DHCP server.
    Returns: dict with 'result', 'uuid' of the new range, and reconfigure status.
    """
    if not interface.strip():
        return {"error": "interface must not be empty"}
    if not start_addr.strip():
        return {"error": "start_addr must not be empty"}
    if not end_addr.strip():
        return {"error": "end_addr must not be empty"}

    api = get_api(ctx)
    api.require_writes()

    range_config: dict[str, str] = {
        "enabled": "1",
        "interface": interface,
        "start_addr": start_addr,
        "end_addr": end_addr,
        "lease_time": lease_time,
    }
    if prefix_len:
        range_config["prefix_len"] = prefix_len
    if ra_mode:
        range_config["ra_mode"] = ra_mode
    if description:
        range_config["description"] = description

    add_result = await api.post("dnsmasq.settings.add_range", {"range": range_config})

    reconfigure_result = await api.post("dnsmasq.service.reconfigure")
    get_config_cache(ctx).invalidate()

    return {
        "result": add_result.get("result", "unknown"),
        "uuid": add_result.get("uuid", ""),
        "reconfigure_status": reconfigure_result.get("status", "unknown"),
    }


@mcp.tool()
async def opn_update_dnsmasq_range(
    ctx: Context,
    uuid: str,
    interface: str | None = None,
    start_addr: str | None = None,
    end_addr: str | None = None,
    prefix_len: str | None = None,
    ra_mode: str | None = None,
    lease_time: str | None = None,
    description: str | None = None,
    enabled: bool | None = None,
) -> dict[str, Any]:
    """Update a dnsmasq DHCP range by UUID and apply the configuration.

    Use this when you need to change the address range, lease time, RA settings,
    or other properties. Only the parameters you provide are changed; all other
    settings are preserved.

    After update, the dnsmasq service is automatically reconfigured. Changes
    take effect immediately.
    Use opn_list_dnsmasq_ranges first to find the UUID.

    Parameters:
    - uuid: range UUID (from opn_list_dnsmasq_ranges)
    - interface: network interface name (e.g. 'lan', 'opt1')
    - start_addr: start of address range
    - end_addr: end of address range
    - prefix_len: IPv6 prefix length (e.g. '64')
    - ra_mode: Router Advertisement mode ('slaac', 'ra-stateless', 'ra-only')
    - lease_time: lease duration (e.g. '24h', '1h')
    - description: human-readable description
    - enabled: enable/disable the range

    Returns: dict with 'result' (str), 'uuid' (str), and 'reconfigure_status'.
    """
    api = get_api(ctx)
    api.require_writes()

    range_config: dict[str, str] = {}
    if interface is not None:
        range_config["interface"] = interface
    if start_addr is not None:
        range_config["start_addr"] = start_addr
    if end_addr is not None:
        range_config["end_addr"] = end_addr
    if prefix_len is not None:
        range_config["prefix_len"] = prefix_len
    if ra_mode is not None:
        range_config["ra_mode"] = ra_mode
    if lease_time is not None:
        range_config["lease_time"] = lease_time
    if description is not None:
        range_config["description"] = description
    if enabled is not None:
        range_config["enabled"] = "1" if enabled else "0"

    result = await api.post("dnsmasq.settings.set_range", {"range": range_config}, path_suffix=uuid)
    reconfigure_result = await api.post("dnsmasq.service.reconfigure")
    get_config_cache(ctx).invalidate()

    return {
        "result": result.get("result", ""),
        "uuid": uuid,
        "reconfigure_status": reconfigure_result.get("status", "unknown"),
    }


@mcp.tool()
async def opn_delete_dnsmasq_range(
    ctx: Context,
    uuid: str,
) -> dict[str, Any]:
    """Delete a dnsmasq DHCP range by UUID and apply the configuration.

    The deletion is applied immediately (dnsmasq is reconfigured automatically).
    Use opn_list_dnsmasq_ranges first to find the UUID.
    Returns: dict with 'result' (str), 'uuid' (str), and 'reconfigure_status'.
    """
    api = get_api(ctx)
    api.require_writes()
    result = await api.post("dnsmasq.settings.del_range", path_suffix=uuid)
    reconfigure_result = await api.post("dnsmasq.service.reconfigure")
    get_config_cache(ctx).invalidate()

    return {
        "result": result.get("result", ""),
        "uuid": uuid,
        "reconfigure_status": reconfigure_result.get("status", "unknown"),
    }


@mcp.tool()
async def opn_reconfigure_dnsmasq(ctx: Context) -> dict[str, Any]:
    """Apply pending dnsmasq DNS/DHCP configuration changes.

    Use this after manually editing dnsmasq settings to apply the changes
    to the running dnsmasq service.

    Note: opn_add_dnsmasq_range auto-reconfigures, so this is only needed
    for manual edits or troubleshooting.

    Note: Requires the dnsmasq DNS/DHCP server.
    Returns: dict with 'status' indicating success or failure.
    """
    api = get_api(ctx)
    api.require_writes()
    result = await api.post("dnsmasq.service.reconfigure")
    get_config_cache(ctx).invalidate()
    return {"status": result.get("status", "unknown"), "service": "dnsmasq"}
