import re
from logging import getLogger
from traceback import format_exc

MAX_ITEMS = 100
MAX_LENGTH = 2048
DEFAULT_OUTPOST_PATH = "/outpost.goauthentik.io"
LOGGER = getLogger("UI")


def _rules(config, service):
    """The location rules of one service, as collect_entries() in authentik_helpers.lua reads them."""

    def value_of(name):
        return config.get(f"{service}_{name}", config.get(name))

    pattern = re.compile(rf"(?:{re.escape(service)}_)?AUTHENTIK_LOCATION_URL(_\d+)?")
    suffixes = {match[1] or "" for match in map(pattern.fullmatch, config) if match}
    rules = []
    for suffix in sorted(suffixes, key=lambda suffix: int(suffix[1:] or 0)):
        url = value_of(f"AUTHENTIK_LOCATION_URL{suffix}")
        if url:
            protect_name = f"AUTHENTIK_LOCATION_PROTECT{suffix}"
            exempt = value_of(protect_name) == "no"
            # A service URL on the number of a global exemption: see collect_entries().
            ambiguous = config.get(protect_name) == "no" and url != config.get(f"AUTHENTIK_LOCATION_URL{suffix}")
            # Leaving a rule out of the service does not remove the global one of the same number.
            shared = config.get("MULTISITE", "no") == "yes" and bool(config.get(f"AUTHENTIK_LOCATION_URL{suffix}"))
            rules.append({"url": url, "protect": not exempt or ambiguous, "shared": shared})
    return rules


def pre_render(**kwargs):
    try:
        config = kwargs["db"].get_config()
        names = config.get("SERVER_NAME", "").split()
        if config.get("MULTISITE", "no") != "yes":
            # One server block answers to every name, and shares one set of rules.
            names = names[:1]
        return {
            "services": [
                {
                    "name": name,
                    "rules": _rules(config, name),
                    "outpost_path": config.get(f"{name}_AUTHENTIK_OUTPOST_PATH", config.get("AUTHENTIK_OUTPOST_PATH", DEFAULT_OUTPOST_PATH)),
                }
                for name in names
                if config.get(f"{name}_USE_AUTHENTIK", config.get("USE_AUTHENTIK", "no")) == "yes"
            ]
        }
    except BaseException:
        LOGGER.debug(format_exc())
        LOGGER.error("Failed to read the authentik location rules")
        return {"services": [], "error": "Could not read the configuration"}


def _short(value):
    # Lua counts bytes, not characters.
    return isinstance(value, str) and len(value.encode(errors="surrogatepass")) <= MAX_LENGTH


def _check(data):
    """Return the payload to send, or raise ValueError with a message for the page."""
    rules, uris = (data.get("rules"), data.get("uris")) if isinstance(data, dict) else (None, None)
    if not isinstance(rules, list) or not isinstance(uris, list):
        raise ValueError("Rules and URIs must be lists")
    if not uris:
        raise ValueError("Enter at least one URI")
    if len(rules) > MAX_ITEMS or len(uris) > MAX_ITEMS:
        raise ValueError(f"Test at most {MAX_ITEMS} rules and {MAX_ITEMS} URIs at a time")
    for rule in rules:
        if not isinstance(rule, dict) or not _short(rule.get("url")) or not isinstance(rule.get("protect"), bool):
            raise ValueError(f"A rule needs a location URL of at most {MAX_LENGTH} bytes")
    paths = []
    for uri in uris:
        if not _short(uri):
            raise ValueError(f"A URI holds at most {MAX_LENGTH} bytes")
        path = re.sub(r"^https?://[^/?#]*", "", uri, flags=re.IGNORECASE)
        if path != uri and not path.startswith("/"):
            path = f"/{path}"
        if not path.startswith("/"):
            raise ValueError(f"A URI must start with /: {uri}")
        paths.append(path)
    outpost_path = data.get("outpost_path", DEFAULT_OUTPOST_PATH)
    if not _short(outpost_path):
        raise ValueError("The outpost path is not valid")
    return {"rules": [{"url": rule["url"], "protect": rule["protect"]} for rule in rules], "uris": paths, "outpost_path": outpost_path}


def authentik(**kwargs):
    """Try location rules on URIs. Nothing is saved: an instance runs the code that handles real requests."""
    try:
        payload = _check(kwargs.get("data"))
    except ValueError as e:
        return {"status": "ko", "message": str(e)}

    for instance in kwargs["bw_instances_utils"].get_instances(status="up"):
        try:
            ok, responses = instance.apiCaller.send_to_apis("POST", "/authentik/locations", data=payload, response=True)
            if ok:
                for answer in responses.values():
                    if "error" in answer["msg"]:
                        return {"status": "ko", "message": answer["msg"]["error"]}
                    return {"status": "ok", "results": answer["msg"]["results"]}
        except BaseException:
            LOGGER.debug(format_exc())
    LOGGER.error("No BunkerWeb instance could try the authentik location rules")
    return {"status": "ko", "message": "No BunkerWeb instance answered"}
