"""SELinux style policy statements: parsing, attribute expansion, neverallow
dominance checks, type transition chains and the policy build lifecycle.

A policy moves ``declared -> expanded -> checked -> compiled -> installed`` and
an install is refused while dominance violations are known.
"""

from __future__ import annotations

import copy
import re

KINDS = ("allow", "neverallow", "typeattribute", "type_transition")
STAGES = ("declared", "expanded", "checked", "compiled", "installed")
MAX_CHAIN = 8

_NAME = re.compile(r"[A-Za-z0-9_]{1,64}\Z")
_CLASS = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
_PERM = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
_STMT = re.compile(r"([a-z_]+)\s+(.+?)\s*;\s*\Z")
_RULE_BODY = re.compile(r"(\S+)\s+(\S+):(\S+)\s+\{?([^{}]*?)\}?\s*\Z")
_ATTR_BODY = re.compile(r"(\S+)\s+(\S+)\s*\Z")
_TRANS_BODY = re.compile(r"(\S+)\s+(\S+):(\S+)\s+(\S+)\s*\Z")


def _name(value, what):
    if not isinstance(value, str) or not _NAME.match(value):
        raise ValueError("bad %s name: %r" % (what, value))
    return value


def _klass(value):
    if not isinstance(value, str) or not _CLASS.match(value):
        raise ValueError("bad object class: %r" % (value,))
    return value


def _perms(text):
    collected = set()
    for item in re.split(r"[\s,]+", text.strip()):
        if not item:
            continue
        if not _PERM.match(item):
            raise ValueError("bad permission: %r" % (item,))
        collected.add(item)
    if not collected:
        raise ValueError("a rule needs at least one permission")
    return sorted(collected)


def parse_statement(text):
    """Parse one policy statement into a normalized mapping."""
    if not isinstance(text, str):
        raise ValueError("statement must be a string")
    line = text.strip()
    if not line:
        raise ValueError("empty statement")
    match = _STMT.match(line)
    if not match:
        raise ValueError("unrecognised policy statement: %r" % line)
    kind, body = match.group(1), match.group(2)
    if kind not in KINDS:
        raise ValueError("unrecognised policy statement: %r" % line)
    if kind == "typeattribute":
        attr = _ATTR_BODY.match(body)
        if not attr:
            raise ValueError("malformed typeattribute")
        return {
            "kind": kind,
            "source": _name(attr.group(1), "type"),
            "target": _name(attr.group(2), "attribute"),
        }
    if kind == "type_transition":
        trans = _TRANS_BODY.match(body)
        if not trans:
            raise ValueError("malformed type_transition")
        return {
            "kind": kind,
            "source": _name(trans.group(1), "source"),
            "target": _name(trans.group(4), "default"),
            "tclass": _klass(trans.group(3)),
            "entry": _name(trans.group(2), "entry"),
        }
    rule = _RULE_BODY.match(body)
    if not rule:
        raise ValueError("malformed %s rule" % kind)
    return {
        "kind": kind,
        "source": _name(rule.group(1), "source"),
        "target": _name(rule.group(2), "target"),
        "tclass": _klass(rule.group(3)),
        "perms": _perms(rule.group(4)),
    }


def parse_model(text):
    """Parse a multi line policy into attributes and rules."""
    if not isinstance(text, str):
        raise ValueError("policy must be a string")
    attributes = []
    rules = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        statement = parse_statement(line)
        if statement["kind"] == "typeattribute":
            attributes.append((statement["source"], statement["target"]))
        else:
            rules.append(statement)
    if not rules:
        raise ValueError("policy declares no rules")
    return {"attributes": sorted(attributes), "rules": rules}


def _graph(model):
    graph = {}
    for member, attribute in model["attributes"]:
        graph.setdefault(member, set()).add(attribute)
    return graph


def expand_types(model):
    """Return every name's transitive attribute set.

    Attributes may point at other attributes, so the closure is followed to
    the end.  A cycle in the attribute graph is an error.  The traversal is
    iterative so long chains cannot exhaust the interpreter stack.
    """
    graph = _graph(model)
    expanded = {}
    for root in sorted(graph):
        if root in expanded:
            continue
        stack = [(root, iter(sorted(graph.get(root, ()))))]
        on_path = {root}
        while stack:
            name, children = stack[-1]
            advanced = False
            for child in children:
                if child in on_path:
                    raise ValueError("attribute cycle through %s" % child)
                if child in expanded:
                    continue
                stack.append((child, iter(sorted(graph.get(child, ())))))
                on_path.add(child)
                advanced = True
                break
            if advanced:
                continue
            collected = set()
            for child in sorted(graph.get(name, ())):
                collected.add(child)
                collected |= expanded[child]
            expanded[name] = frozenset(collected)
            on_path.discard(name)
            stack.pop()
    return expanded


def _domain(members, name):
    """Concrete subjects behind a rule side: the name itself plus its members."""
    return members(name) | {name}


def check_neverallow(model):
    """Return the neverallow rules that are fully covered by an allow rule.

    A neverallow is violated when some allow rule admits its whole permission
    set (a superset, not necessarily an equal set) between concrete source and
    target types.  Both sides are expanded through the attribute closure, and
    a side that names an attribute also counts that name itself.
    """
    expanded = expand_types(model)

    def members(attribute):
        return {name for name, attributes in expanded.items() if attribute in attributes}

    def domain(name):
        return _domain(members, name)

    allows = [rule for rule in model["rules"] if rule["kind"] == "allow"]
    allow_sides = [
        (rule, domain(rule["source"]), domain(rule["target"])) for rule in allows
    ]
    violations = set()
    for rule in model["rules"]:
        if rule["kind"] != "neverallow":
            continue
        wanted = frozenset(rule["perms"])
        for source in sorted(domain(rule["source"])):
            for target in sorted(domain(rule["target"])):
                for allow, allow_sources, allow_targets in allow_sides:
                    if allow["tclass"] != rule["tclass"]:
                        continue
                    if source not in allow_sources:
                        continue
                    if target not in allow_targets:
                        continue
                    if wanted <= set(allow["perms"]):
                        violations.add(
                            (source, target, rule["tclass"], tuple(sorted(wanted)))
                        )
    return [
        {"source": source, "target": target, "tclass": tclass, "perms": list(perms)}
        for source, target, tclass, perms in sorted(violations)
    ]


def next_domain(model, source, tclass, limit=MAX_CHAIN):
    """Follow type_transition rules from ``source`` to its final domain."""
    _name(source, "source")
    _klass(tclass)
    current = source
    seen = {source}
    steps = 0
    while True:
        matches = [
            rule
            for rule in model["rules"]
            if rule["kind"] == "type_transition"
            and rule["source"] == current
            and rule["tclass"] == tclass
        ]
        if not matches:
            return current
        if len(matches) > 1:
            raise ValueError("ambiguous type transition for %s" % current)
        current = matches[0]["target"]
        steps += 1
        if current in seen:
            raise ValueError("type transition cycle through %s" % current)
        if steps > limit:
            raise ValueError("type transition chain is too long")
        seen.add(current)


def compile_policy(model):
    """Compile the model into a canonical, sorted mapping."""
    rules = []
    for rule in model["rules"]:
        item = {
            "kind": rule["kind"],
            "source": rule["source"],
            "target": rule["target"],
            "tclass": rule["tclass"],
        }
        if "perms" in rule:
            item["perms"] = list(rule["perms"])
        if "entry" in rule:
            item["entry"] = rule["entry"]
        rules.append(item)
    rules = sorted(
        rules,
        key=lambda item: (item["kind"], item["source"], item["target"], item["tclass"]),
    )
    return {
        "attributes": [list(pair) for pair in sorted(model["attributes"])],
        "rules": rules,
    }


def open_policy(text):
    """Open a policy session at the declared stage."""
    model = parse_model(text)
    return {
        "stage": "declared",
        "model": model,
        "expanded": None,
        "violations": None,
        "compiled": None,
        "installed_at": None,
    }


def advance_policy(session, stage, payload=None):
    """Return a new policy session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live policy")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = session["stage"]
    current_index = STAGES.index(current)
    target_index = STAGES.index(stage)
    if target_index != current_index + 1:
        raise ValueError("policy stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "expanded":
        if payload is not None:
            raise ValueError("expansion takes no payload")
        state["expanded"] = {
            name: sorted(values) for name, values in expand_types(state["model"]).items()
        }
    elif stage == "checked":
        if payload is not None:
            raise ValueError("checking takes no payload")
        state["violations"] = check_neverallow(state["model"])
    elif stage == "compiled":
        if payload is not None:
            raise ValueError("compilation takes no payload")
        state["compiled"] = compile_policy(state["model"])
    else:
        if state["violations"] is None:
            raise ValueError("policy must be checked before installation")
        if state["violations"]:
            raise ValueError("policy still violates a neverallow rule")
        if not isinstance(payload, int) or isinstance(payload, bool) or payload < 0:
            raise ValueError("install time must be a non-negative integer")
        state["installed_at"] = payload
    state["stage"] = stage
    return state
