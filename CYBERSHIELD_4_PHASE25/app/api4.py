"""Local adapter. Only the host registers file capabilities."""

from core4 import question, scan


def dispatch(request, files, **policy):
    if (
        not isinstance(request, dict)
        or set(request) != {"version", "operation", "input"}
        or type(request["version"]) is not int
        or request["version"] != 1
    ):
        return {"error": "invalid_request"}
    value = request["input"]
    if not isinstance(value, str) or not 1 <= len(value) <= 512:
        return {"error": "invalid_input"}
    if request["operation"] == "scan":
        if value not in files:
            return {"error": "unknown_file_id"}
        return {"result": scan(files[value], **policy)}
    if request["operation"] == "question":
        try:
            return {"result": question(value)}
        except Exception:  # noqa: BLE001 - return a stable API error
            return {"error": "model_unavailable"}
    return {"error": "unknown_operation"}
