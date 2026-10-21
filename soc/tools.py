"""Helpers for the editable scanner-tool catalogue (``soc.ScannerTool``)."""
from intergration.vulnerability.tool_defaults import BUILTIN_TOOLS, builtin_fields

EDITABLE_FIELDS = [
    "name", "category", "icon", "tags", "description", "target_hint", "image", "command",
    "parser", "severity", "timeout", "mem_limit", "output_mount", "read_only", "env", "enabled",
]

# Service gate (subscriptions.require_service) for each category.
CATEGORY_SERVICE = {
    "vuln": "vuln_scanning", "recon": "vuln_scanning",
    "brand": "brand_protection", "monitoring": None,
}


def ensure_builtin_tools(model=None):
    """Create any missing platform-default tool rows. Never overwrites edits."""
    if model is None:
        from soc.models import ScannerTool as model
    existing = set(model.objects.filter(tenant__isnull=True).values_list("key", flat=True))
    created = 0
    for spec in BUILTIN_TOOLS:
        if spec["key"] in existing:
            continue
        fields = builtin_fields(spec["key"])
        model.objects.create(
            tenant=None, key=spec["key"], builtin=True,
            **{k: fields[k] for k in EDITABLE_FIELDS if k in fields and k != "enabled"},
            runner=fields.get("runner", "docker"),
        )
        created += 1
    return created


def reset_to_default(tool):
    """Restore a built-in tool's factory values. Returns False for custom tools."""
    fields = builtin_fields(tool.key)
    if not fields:
        return False
    for k in EDITABLE_FIELDS:
        if k in fields and k != "enabled":
            setattr(tool, k, fields[k])
    tool.runner = fields.get("runner", "docker")
    tool.save()
    return True


def availability(tools):
    """{key: {available, mode, cached, hint}} for the given tool rows."""
    from intergration.vulnerability import docker_runner
    from intergration.vulnerability.registry import use_docker, tool_availability

    docker_ok = use_docker() and docker_runner.docker_available()
    legacy = None
    out = {}
    for t in tools:
        if t.runner == "api":
            legacy = legacy or tool_availability()
            info = legacy.get(t.key, {"available": False, "mode": "unavailable", "hint": ""})
            out[t.key] = {"available": info["available"], "mode": info["mode"],
                          "cached": False, "hint": info.get("hint", "Connect it in Settings → Integrations.")}
        elif docker_ok and t.image:
            out[t.key] = {"available": True, "mode": "docker", "cached": None,
                          "hint": f"Runs {t.image} on demand."}
        else:
            # Without Docker, the original built-ins can still use a local binary.
            legacy = legacy or tool_availability()
            info = legacy.get(t.key) if t.builtin else None
            if info and info.get("available"):
                out[t.key] = {"available": True, "mode": info["mode"], "cached": False, "hint": info.get("hint", "")}
            else:
                out[t.key] = {"available": False, "mode": "unavailable", "cached": False,
                              "hint": "Needs Docker on the server." if t.image else "No Docker image set."}
    return out


def tool_payload(t, avail=None):
    """JSON-friendly description of a tool for the browser."""
    from intergration.vulnerability.tool_engine import PLACEHOLDERS
    a = (avail or {}).get(t.key, {})
    return {
        "key": t.key, "name": t.name, "category": t.category, "icon": t.icon or "🧰",
        "tags": [x.strip() for x in (t.tags or "").split(",") if x.strip()],
        "description": t.description, "target_hint": t.target_hint,
        "command": t.command, "image": t.image, "runner": t.runner,
        "available": a.get("available", False), "hint": a.get("hint", ""),
        "uses": [p for p in PLACEHOLDERS if "{" + p + "}" in (t.command or "")],
    }
