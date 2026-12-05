import ipaddress


def get_public_ip(value):
    """Return a public unicast IP, or None if it should not be queried."""
    if not isinstance(value, str):
        return None

    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        # Ignore missing or malformed IP addresses.
        return None

    # Exclude multicast and non-global addresses from reputation lookups.
    if address.is_multicast or not address.is_global:
        return None

    return str(address)