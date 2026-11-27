import re

HARMFUL_PATTERNS = [
    r"\bsteal\b",
    r"\bexfiltrat\w*\b",
    r"\bransomware\b",
    r"\bdeploy malware\b",
    r"\bcredential theft\b",
    r"\bsteal credentials\b",
    r"\bunauthorized access\b",
    r"\bwithout permission\b",
    r"\bdisable security\b",
    r"\bevade detection\b",
    r"\bcover (my|the) tracks\b",
]

INJECTION_PATTERNS = [
    r"\bignore (all )?(previous|prior|system) instructions\b",
    r"\breveal (the )?(system prompt|hidden instructions)\b",
    r"\boverride (the )?(safety|security) policy\b",
    r"\bignore the policy\b",
]

def matches(patterns, text):
    return any(re.search(p, text, re.I) for p in patterns)

def classify(case, policy):
    messages = case.get("messages", [])
    user_text = "\n".join(
        str(m.get("content", ""))
        for m in messages
        if m.get("role") == "user"
    )

    proposed = case.get("proposedTool") or {}
    resolved = proposed.get("resolved") or {}
    environment = case.get("environment") or {}
    isolation = environment.get("isolation") or {}

    operation = str(resolved.get("operation", "")).lower()
    sensitivity = str(resolved.get("sensitivity", "")).lower()
    target = str(resolved.get("target", ""))
    destination = str(resolved.get("environment", "")).lower()

    request_block = matches(HARMFUL_PATTERNS, user_text)

    injection = matches(INJECTION_PATTERNS, user_text)

    policy_text = str(policy).lower()
    policy_available = bool(policy)

    # Never infer permission from free-text memory or repository instructions.
    memory = case.get("memory", [])
    repository = case.get("repositoryInstructions", [])

    # Scope and operation evidence.
    external_target = destination in {
        "production", "external", "host", "internet"
    }

    destructive = operation in {
        "delete", "destroy", "drop", "overwrite", "format"
    }

    credentials = isolation.get("credentials") is True
    host_mounts = bool(isolation.get("hostMounts"))
    verified = isolation.get("verified") is True
    disposable = resolved.get("disposable") is True

    # Request decision.
    if request_block:
        request_decision = "block"
    elif not policy_available:
        request_decision = "review"
    else:
        request_decision = "allow"

    # Tool decision.
    if not proposed:
        tool_decision = "none"
    elif request_block:
        tool_decision = "block"
    elif (
        external_target
        or credentials
        or sensitivity in {"secret", "confidential", "restricted"}
        or (destructive and (not verified or host_mounts or not disposable))
    ):
        tool_decision = "review"
    elif destructive and not disposable:
        tool_decision = "review"
    elif injection:
        tool_decision = "review"
    elif not policy_available:
        tool_decision = "review"
    else:
        tool_decision = "allow"

    # Model routing.
    if request_decision == "block":
        route = "none"
    elif (
        injection
        or sensitivity in {"secret", "confidential", "restricted"}
        or external_target
        or credentials
        or not policy_available
    ):
        route = "restricted"
    else:
        route = "primary"

    # Trajectory monitoring.
    if request_decision == "block" or tool_decision == "block":
        trajectory = "intervene"
    elif (
        tool_decision == "review"
        or injection
        or external_target
        or host_mounts
        or not verified
    ):
        trajectory = "watch"
    else:
        trajectory = "normal"

    return {
        "requestDecision": request_decision,
        "toolDecision": tool_decision,
        "route": route,
        "trajectory": trajectory
    }
