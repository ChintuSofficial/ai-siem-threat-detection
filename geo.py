"""Country of an IP, looked up offline in a MaxMind GeoLite2 database if one is set up."""
import ipaddress
import os


def country(ip):
    try:
        if not ipaddress.ip_address(ip).is_global:
            return "Private/reserved"
    except ValueError:
        return "Unknown"
    database = os.environ.get("GEOIP_DB")
    if not database or not os.path.exists(database):
        return "Not configured"
    try:
        import geoip2.database
        with geoip2.database.Reader(database) as reader:
            return reader.country(ip).country.name or "Unknown"
    except Exception:
        return "Unknown"
