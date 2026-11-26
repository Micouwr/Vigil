"""Shared routing-policy module.

The single authoritative implementation of routing-policy
interpretation (Rev11 Section 7.1). The router uses this module to
make routing decisions. The viewer uses the same module to separately
validate persisted decisions. There is one parser and one evaluator;
the separation between router and viewer is in the operation, not in
the code.

This module never uses eval() or exec(). Conditions are parsed into a
structured form (field, operator, value) and evaluated with explicit
code (Rev11 Section 8.1).

Evaluator version: "1.0". Bump it manually when the interpretation
logic changes (the parser, the condition evaluation, the precedence
application, or the fallback behavior). Do not bump it when the policy
configuration changes; that is routing_policy_version (Rev11
Section 9.7).
"""

import ast
import hashlib
import importlib.util
import json
import math
import os
import re
import sys

import yaml

EVALUATOR_VERSION = "1.0"

ALLOWED_FIELDS = ("ticket_type", "confidence_score", "pii_detected")

TICKET_TYPES = (
    "access_request",
    "password_reset",
    "software_issue",
    "hardware_issue",
    "billing_question",
    "compliance_flag",
    "unknown",
)

ROUTES = ("human_agent", "automated_response")

POLICY_LEVEL_FIELDS = ("routing_policy_version", "fingerprint", "rules")
RULE_FIELDS = ("rule_id", "condition", "route", "reason")

FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^\d+(\.\d+)*$")
NUMBER_RE = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")

POLICY_DIR = "governance/config/routing_policies"

PII_INVARIANT_REASON = (
    "The routing evaluator received an unknown PII state for a "
    "completed routing decision; human review required as a safeguard."
)
NO_MATCH_REASON = (
    "The routing evaluator encountered an unexpected no-match "
    "condition; human review required as a safeguard."
)


def invalid_input_reason(field):
    """The handling_reason for an invalid required input (Section 9.6)."""
    return (
        "The routing evaluator could not evaluate the routing "
        "condition for field " + field + " because the value was "
        "missing, null, or invalid; human review required as a "
        "safeguard."
    )


class Policy:
    """A loaded and validated routing policy."""

    def __init__(self, version, fingerprint, rules):
        self.version = version
        self.fingerprint = fingerprint
        self.rules = rules


class Rule:
    """One routing rule, with its parsed and canonical condition."""

    def __init__(self, rule_id, condition, route, reason, parsed,
                 canonical_condition):
        self.rule_id = rule_id
        self.condition = condition
        self.route = route
        self.reason = reason
        self.parsed = parsed
        self.canonical_condition = canonical_condition


def parse_condition(condition):
    """Parse a condition string into a structured form.

    Returns one of:
      {"kind": "else"}
      {"kind": "bare", "field": "pii_detected"}
      {"kind": "comparison", "field": ..., "operator": ...,
       "value": ...}
    The value is a float for confidence_score, a string for
    ticket_type, and a bool for pii_detected.
    Raises ValueError for any malformed condition (Section 8.8).
    """
    if not isinstance(condition, str):
        raise ValueError("condition must be a string")
    text = condition.strip()
    if text == "else":
        return {"kind": "else"}
    operator, op_pos = _find_operator(text)
    if operator is None:
        if text == "pii_detected":
            return {"kind": "bare", "field": "pii_detected"}
        if text in ("ticket_type", "confidence_score"):
            raise ValueError(
                "bare condition is permitted only for pii_detected: "
                + repr(text))
        raise ValueError("unrecognized condition: " + repr(text))
    field = text[:op_pos].strip()
    value_text = text[op_pos + len(operator):].strip()
    if field not in ALLOWED_FIELDS:
        raise ValueError("unknown field in condition: " + repr(field))
    if field == "confidence_score":
        if operator not in ("==", "<", ">", "<=", ">="):
            raise ValueError(
                "unsupported operator for confidence_score: " + operator)
        return {"kind": "comparison", "field": field,
                "operator": operator,
                "value": _parse_number(value_text)}
    if field == "ticket_type":
        if operator != "==":
            raise ValueError(
                "unsupported operator for ticket_type: " + operator)
        return {"kind": "comparison", "field": field,
                "operator": operator,
                "value": _parse_quoted_string(value_text)}
    if field == "pii_detected":
        if operator != "==":
            raise ValueError(
                "unsupported operator for pii_detected: " + operator)
        if value_text == "True":
            return {"kind": "comparison", "field": field,
                    "operator": operator, "value": True}
        if value_text == "False":
            return {"kind": "comparison", "field": field,
                    "operator": operator, "value": False}
        raise ValueError(
            "pii_detected literal must be True or False: "
            + repr(value_text))
    raise ValueError("unknown field in condition: " + repr(field))


def _find_operator(text):
    """Find the first comparison operator, longest match first.

    Returns (operator, position) or (None, None). The field name
    precedes the operator and cannot contain quotes, so the first
    operator occurrence is outside any quoted string (Section 8.5).
    """
    i = 0
    while i < len(text):
        two = text[i:i + 2]
        if two in ("==", "<=", ">="):
            return (two, i)
        if text[i] in ("<", ">"):
            return (text[i], i)
        i += 1
    return (None, None)


def _parse_number(value_text):
    """Parse a numeric literal against the strict grammar (Section 8.3)."""
    if not NUMBER_RE.match(value_text):
        raise ValueError(
            "numeric literal does not match the strict grammar: "
            + repr(value_text))
    value = float(value_text)
    if not math.isfinite(value):
        raise ValueError("numeric literal is not finite: "
                         + repr(value_text))
    return value


def _parse_quoted_string(value_text):
    """Parse a double-quoted string literal (Sections 8.2, 8.4)."""
    if len(value_text) < 2 or value_text[0] != '"':
        raise ValueError(
            "ticket_type literal must be a double-quoted string: "
            + repr(value_text))
    chars = []
    i = 1
    while i < len(value_text):
        ch = value_text[i]
        if ch == "\\":
            if i + 1 >= len(value_text):
                raise ValueError("trailing backslash in string literal")
            nxt = value_text[i + 1]
            if nxt == '"':
                chars.append('"')
            elif nxt == "\\":
                chars.append("\\")
            else:
                raise ValueError(
                    "unsupported escape sequence in string literal: \\"
                    + nxt)
            i += 2
            continue
        if ch == '"':
            rest = value_text[i + 1:]
            if rest.strip() != "":
                raise ValueError(
                    "non-whitespace content after the closing quote")
            return "".join(chars)
        chars.append(ch)
        i += 1
    raise ValueError("unterminated string literal: " + repr(value_text))


def canonical_condition(parsed):
    """The canonical form of a parsed condition (Section 7.4)."""
    kind = parsed["kind"]
    if kind == "else":
        return "else"
    if kind == "bare":
        return parsed["field"]
    field = parsed["field"]
    operator = parsed["operator"]
    value = parsed["value"]
    if field == "ticket_type":
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        canonical_value = '"' + escaped + '"'
    elif field == "confidence_score":
        if value == 0.0:
            canonical_value = "0.0"
        else:
            canonical_value = repr(value)
    else:
        canonical_value = "True" if value else "False"
    return field + " " + operator + " " + canonical_value


def canonical_rules(rules):
    """The canonical object for fingerprinting (Section 7.4)."""
    return {"rules": [
        {"rule_id": rule.rule_id,
         "condition": rule.canonical_condition,
         "route": rule.route,
         "reason": rule.reason}
        for rule in rules]}


def compute_fingerprint(rules):
    """SHA-256 hex digest of the canonical rules (Section 7.4)."""
    text = json.dumps(canonical_rules(rules), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_valid_version(version):
    """Whether a version string matches the allowed pattern (Section 7.5)."""
    return isinstance(version, str) and VERSION_RE.match(version) is not None


def artifact_filename(version):
    """The artifact filename for a validated version string (Section 7.5)."""
    return "v" + version + ".yaml"


def artifact_path(policy_dir, version):
    """The controlled artifact path for a version (Section 7.5)."""
    return os.path.join(policy_dir, artifact_filename(version))


class _StrictLoader(yaml.SafeLoader):
    """A YAML loader that rejects duplicate keys (Section 7.4)."""


def _construct_mapping(loader, node):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in mapping:
            raise ValueError("duplicate key in policy YAML: " + repr(key))
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def _check_yaml_events(text):
    """Reject aliases, anchors, merge keys, and custom tags (Section 7.4).

    Checked at the YAML event-stream level: the composed node tree
    resolves aliases to the anchored node, so the event stream is the
    reliable place to see them.
    """
    try:
        events = list(yaml.parse(text))
    except yaml.YAMLError as exc:
        raise ValueError("policy YAML cannot be parsed: " + str(exc))
    for event in events:
        if isinstance(event, yaml.events.AliasEvent):
            raise ValueError("YAML aliases are not permitted in a policy")
        if getattr(event, "anchor", None):
            raise ValueError("YAML anchors are not permitted in a policy")
        tag = getattr(event, "tag", None)
        if tag is not None and not tag.startswith("tag:yaml.org,2002:"):
            raise ValueError(
                "custom YAML tags are not permitted in a policy")
        if (isinstance(event, yaml.events.ScalarEvent)
                and event.value == "<<"):
            raise ValueError(
                "YAML merge keys are not permitted in a policy")


def load_policy_from_text(text):
    """Load and validate a policy from its YAML text. Raises ValueError."""
    _check_yaml_events(text)
    try:
        data = yaml.load(text, Loader=_StrictLoader)
    except yaml.YAMLError as exc:
        raise ValueError("policy YAML cannot be parsed: " + str(exc))
    return _validate_policy_data(data)


def load_policy(path):
    """Load and validate a policy artifact file. Raises ValueError."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise ValueError("policy artifact cannot be read: " + str(exc))
    return load_policy_from_text(text)


def _validate_policy_data(data):
    """Validate parsed policy data and build a Policy (Section 7.1)."""
    if not isinstance(data, dict):
        raise ValueError("policy artifact must be a mapping")
    for key in data:
        if key not in POLICY_LEVEL_FIELDS:
            raise ValueError(
                "unknown policy-level field: " + repr(key))
    for key in POLICY_LEVEL_FIELDS:
        if key not in data:
            raise ValueError("missing policy-level field: " + repr(key))
    version = data["routing_policy_version"]
    if not isinstance(version, str) or not is_valid_version(version):
        raise ValueError(
            "routing_policy_version must be a version string: "
            + repr(version))
    stored = data["fingerprint"]
    if not isinstance(stored, str) or FINGERPRINT_RE.match(stored) is None:
        raise ValueError(
            "fingerprint must be 64 lowercase hex characters: "
            + repr(stored))
    raw_rules = data["rules"]
    if not isinstance(raw_rules, list) or len(raw_rules) == 0:
        raise ValueError("rules must be a non-empty list")
    rules = []
    seen_ids = set()
    for raw in raw_rules:
        rules.append(_validate_rule(raw, seen_ids))
    else_count = sum(1 for rule in rules
                     if rule.parsed["kind"] == "else")
    if else_count != 1:
        raise ValueError(
            "policy must contain exactly one else rule, found "
            + str(else_count))
    if rules[-1].parsed["kind"] != "else":
        raise ValueError("the else rule must be the last rule")
    calculated = compute_fingerprint(rules)
    if calculated != stored:
        raise ValueError(
            "calculated fingerprint does not match the stored "
            "fingerprint")
    return Policy(version, stored, rules)


def _validate_rule(raw, seen_ids):
    """Validate one rule object and build a Rule (Section 7.1)."""
    if not isinstance(raw, dict):
        raise ValueError("each rule must be a mapping")
    for key in raw:
        if key not in RULE_FIELDS:
            raise ValueError("unknown rule field: " + repr(key))
    for key in RULE_FIELDS:
        if key not in raw:
            raise ValueError("missing rule field: " + repr(key))
    rule_id = raw["rule_id"]
    if not isinstance(rule_id, str):
        raise ValueError("rule_id must be a string")
    rule_id = rule_id.strip()
    if rule_id == "" or any(ch.isspace() for ch in rule_id):
        raise ValueError("rule_id must not contain whitespace: "
                         + repr(raw["rule_id"]))
    if rule_id in seen_ids:
        raise ValueError("duplicate rule_id: " + repr(rule_id))
    seen_ids.add(rule_id)
    condition = raw["condition"]
    if not isinstance(condition, str):
        raise ValueError("condition must be a string")
    parsed = parse_condition(condition)
    route = raw["route"]
    if not isinstance(route, str):
        raise ValueError("route must be a string")
    route = route.strip()
    if route not in ROUTES:
        raise ValueError("route must be human_agent or "
                         "automated_response: " + repr(raw["route"]))
    reason = raw["reason"]
    if not isinstance(reason, str):
        raise ValueError("reason must be a string")
    reason = reason.strip()
    return Rule(rule_id, condition, route, reason, parsed,
                canonical_condition(parsed))


def evaluate(policy, result):
    """Evaluate the policy against a result dict (Section 9.1).

    Returns (decision, failure). On a match, decision is
    {"rule_id": ..., "route": ..., "reason": ...} and failure is None.
    On a controlled evaluator failure, decision is None and failure is
    {"handling_reason": ..., "field": ...} where "field" is present
    only for an invalid-required-input failure.
    """
    pii = result.get("pii_detected", None)
    if not isinstance(pii, bool):
        return (None, {"handling_reason": PII_INVARIANT_REASON})
    for rule in policy.rules:
        parsed = rule.parsed
        if parsed["kind"] == "else":
            return ({"rule_id": rule.rule_id, "route": rule.route,
                     "reason": rule.reason}, None)
        field = parsed["field"]
        value = result.get(field, None)
        if parsed["kind"] == "bare":
            if not isinstance(value, bool):
                return (None, {"handling_reason":
                               invalid_input_reason(field),
                               "field": field})
            if value:
                return ({"rule_id": rule.rule_id, "route": rule.route,
                         "reason": rule.reason}, None)
            continue
        if field == "confidence_score":
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(value)
                    or value < 0.0 or value > 1.0):
                return (None, {"handling_reason":
                               invalid_input_reason(field),
                               "field": field})
            matched = _compare(value, parsed["operator"], parsed["value"])
        elif field == "ticket_type":
            if (not isinstance(value, str)
                    or value not in TICKET_TYPES):
                return (None, {"handling_reason":
                               invalid_input_reason(field),
                               "field": field})
            matched = _compare(value, parsed["operator"], parsed["value"])
        else:
            if not isinstance(value, bool):
                return (None, {"handling_reason":
                               invalid_input_reason(field),
                               "field": field})
            matched = _compare(value, parsed["operator"], parsed["value"])
        if matched:
            return ({"rule_id": rule.rule_id, "route": rule.route,
                     "reason": rule.reason}, None)
    return (None, {"handling_reason": NO_MATCH_REASON})


def _compare(left, operator, right):
    """Apply one comparison operator to two already-validated values."""
    if operator == "==":
        return left == right
    if operator == "<":
        return left < right
    if operator == ">":
        return left > right
    if operator == "<=":
        return left <= right
    if operator == ">=":
        return left >= right
    raise ValueError("unsupported operator: " + operator)


def discover_scope(entry_path, repo_root, reader=None, exists=None):
    """Transitive closure of repository-controlled imports (Section 9.7).

    Parses each module with ast and follows Import and ImportFrom
    nodes (absolute and relative). reader maps a repository-relative
    path to the file content (a string) or None when the file is
    absent; exists maps a path to True when the file exists. Both
    default to the working tree on disk. A caller computing the
    committed scope passes a reader and exists backed by the Git
    object store. Returns (scope, unresolved) where scope is a set of
    repository-relative paths and unresolved is a list of import
    targets that could not be resolved to a repository file. Raises
    ValueError if a dynamic import (importlib.import_module,
    __import__, exec, or eval) is encountered, because the scope is
    then uncomputable.
    """
    if reader is None:
        reader = _disk_reader(repo_root)
    if exists is None:
        exists = _disk_exists(repo_root)
    entry_rel = os.path.relpath(entry_path, repo_root)
    scope = set()
    unresolved = []
    queue = [entry_rel]
    while queue:
        rel = queue.pop()
        if rel in scope:
            continue
        scope.add(rel)
        source = reader(rel)
        if source is None:
            unresolved.append(rel)
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            unresolved.append(rel)
            continue
        package = _package_of(rel)
        module_aliases, function_aliases, builtins_module_aliases = (
            _importlib_aliases(tree))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    _follow_import(alias.name, package, repo_root,
                                   scope, queue, unresolved, exists)
            elif isinstance(node, ast.ImportFrom):
                _follow_import_from(node, package, repo_root,
                                    scope, queue, unresolved, exists)
            elif isinstance(node, ast.Call):
                _check_dynamic_import(node, module_aliases,
                                      function_aliases,
                                      builtins_module_aliases)
    return (scope, unresolved)


def _disk_reader(repo_root):
    """A reader backed by the working tree on disk."""
    def read(rel):
        try:
            with open(os.path.join(repo_root, rel), "r",
                      encoding="utf-8") as handle:
                return handle.read()
        except (OSError, UnicodeDecodeError):
            return None
    return read


def _disk_exists(repo_root):
    """An existence check backed by the working tree on disk."""
    def check(rel):
        return os.path.isfile(os.path.join(repo_root, rel))
    return check


def _package_of(rel):
    """The dotted package of a repository-relative module path."""
    parts = rel.replace(os.sep, "/").split("/")
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts = parts[:-1] + [parts[-1][:-3]]
    return ".".join(parts[:-1]) if len(parts) > 1 else ""


def _follow_import(name, package, repo_root, scope, queue, unresolved,
                   exists):
    rel = _module_to_rel(name, exists)
    if rel is None:
        if not _is_external(name):
            unresolved.append(name)
        return
    if rel not in scope:
        queue.append(rel)


def _is_external(name):
    """Whether a module name resolves to a stdlib or installed package.

    External dependencies are out of the evaluator source scope
    (captured by the environment manifest), not unresolved (Section 9.7).
    """
    top = name.split(".")[0]
    if top in sys.stdlib_module_names:
        return True
    try:
        return importlib.util.find_spec(top) is not None
    except (ImportError, ValueError):
        return False


def _follow_import_from(node, package, repo_root, scope, queue, unresolved,
                        exists):
    level = node.level or 0
    if level == 0:
        base = node.module or ""
    else:
        parts = package.split(".") if package else []
        keep = len(parts) - level + 1
        if keep < 0:
            unresolved.append("." * level + (node.module or ""))
            return
        base_parts = parts[:keep]
        if node.module:
            base_parts.append(node.module)
        base = ".".join(base_parts)
    for alias in node.names:
        if alias.name == "*":
            name = base
        elif base:
            name = base + "." + alias.name
        else:
            name = alias.name
        rel = _module_to_rel(name, exists)
        if rel is None:
            if not _is_external(name):
                unresolved.append(name)
            continue
        if rel not in scope:
            queue.append(rel)
    if base:
        rel = _module_to_rel(base, exists)
        if rel is not None and rel not in scope:
            queue.append(rel)


def _module_to_rel(name, exists):
    """Map a dotted module name to a repository-relative path, or None."""
    parts = name.split(".")
    candidate = "/".join(parts) + ".py"
    if exists(candidate):
        return candidate
    candidate = "/".join(parts) + "/__init__.py"
    if exists(candidate):
        return candidate
    return None


def _importlib_aliases(tree):
    """Names bound to importlib and to import_module in a module (Section 9.7).

    Returns (module_aliases, function_aliases, builtins_module_aliases).
    `import importlib` binds `importlib`; `import importlib as X` binds X
    to the module; `from importlib import import_module` (optionally `as Y`)
    binds import_module (or Y) to the function. Raises ValueError on
    `from importlib import *`, because import_module could then be
    called by its bare name and the scope is uncomputable. Also collects
    names bound to eval, exec, and __import__ from builtins: `from
    builtins import eval` (optionally `as e`) binds eval (or e) to the
    function, so a call through that name is a call to eval. And names
    bound to the builtins module itself (`import builtins`, optionally
    `as X`), so an attribute call such as builtins.eval is detected.
    """
    module_aliases = set()
    function_aliases = set()
    builtins_module_aliases = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                first = alias.name.split(".")[0]
                if first == "importlib":
                    if alias.asname is not None:
                        if alias.name == "importlib":
                            module_aliases.add(alias.asname)
                        elif alias.name == "importlib.import_module":
                            function_aliases.add(alias.asname)
                    else:
                        module_aliases.add("importlib")
                elif first == "builtins":
                    if alias.asname is not None:
                        if alias.name == "builtins":
                            builtins_module_aliases.add(alias.asname)
                    else:
                        builtins_module_aliases.add("builtins")
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0:
                continue
            if node.module == "importlib":
                for alias in node.names:
                    if alias.name == "*":
                        raise ValueError(
                            "dynamic import makes the evaluator scope "
                            "uncomputable: from importlib import *")
                    if alias.name == "import_module":
                        function_aliases.add(alias.asname or "import_module")
            elif node.module == "builtins":
                for alias in node.names:
                    if alias.name in ("eval", "exec", "__import__"):
                        function_aliases.add(alias.asname or alias.name)
    return (module_aliases, function_aliases, builtins_module_aliases)


def _check_dynamic_import(node, module_aliases, function_aliases,
                          builtins_module_aliases):
    """Raise ValueError if a call is a dynamic import (Section 9.7).

    Detects the literal forms (__import__, eval, exec, and
    importlib.import_module) and the aliased forms: importlib imported
    under an alias with import_module called through it, and
    import_module imported directly (optionally under an alias) and
    called by name. Also detects eval, exec, and __import__ imported
    from builtins under an alias and called through it, and an
    attribute call on the builtins module (builtins.eval, builtins.exec,
    builtins.__import__). A call to another importlib attribute, such as
    importlib.util.find_spec, is not a dynamic import.
    """
    func = node.func
    if isinstance(func, ast.Name) and func.id in ("__import__", "eval",
                                                  "exec"):
        raise ValueError(
            "dynamic import makes the evaluator scope uncomputable: "
            + func.id)
    if isinstance(func, ast.Name) and func.id in function_aliases:
        raise ValueError(
            "dynamic import makes the evaluator scope uncomputable: "
            + func.id)
    if (isinstance(func, ast.Attribute)
            and func.attr == "import_module"
            and isinstance(func.value, ast.Name)
            and func.value.id in module_aliases):
        raise ValueError(
            "dynamic import makes the evaluator scope uncomputable: "
            "importlib.import_module")
    if (isinstance(func, ast.Attribute)
            and func.attr in ("eval", "exec", "__import__")
            and isinstance(func.value, ast.Name)
            and func.value.id in builtins_module_aliases):
        raise ValueError(
            "dynamic import makes the evaluator scope uncomputable: "
            "builtins." + func.attr)
