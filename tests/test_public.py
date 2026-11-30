"""Public contract tests for SELinux style policy compilation."""

from __future__ import annotations

import pytest

from selpol import (
    advance_policy,
    check_neverallow,
    expand_types,
    next_domain,
    open_policy,
    parse_model,
    parse_statement,
)


def test_statements_are_normalised_and_unknown_kinds_fail() -> None:
    parsed = parse_statement("allow httpd_t var_t:file { write read write };")
    assert parsed["kind"] == "allow"
    assert parsed["perms"] == ["read", "write"]
    with pytest.raises(ValueError):
        parse_statement("auditallow httpd_t var_t:file read;")
    with pytest.raises(ValueError):
        parse_statement("allow httpd_t var_t:File read;")


def test_attribute_expansion_is_transitive() -> None:
    model = parse_model(
        """
        typeattribute httpd_t domain;
        typeattribute domain base;
        typeattribute base platform;
        allow httpd_t var_t:file read;
        """
    )
    assert expand_types(model)["httpd_t"] == frozenset({"base", "domain", "platform"})


def test_neverallow_violations_follow_attribute_members() -> None:
    model = parse_model(
        """
        typeattribute httpd_t domain;
        allow httpd_t var_t:file { write read };
        neverallow domain var_t:file read;
        """
    )
    assert check_neverallow(model) == [
        {"source": "httpd_t", "target": "var_t", "tclass": "file", "perms": ["read"]}
    ]


def test_type_transition_cycles_are_refused() -> None:
    model = parse_model(
        """
        type_transition init_t exec_t:process httpd_t;
        type_transition httpd_t shell_t:process init_t;
        neverallow init_t var_t:file read;
        """
    )
    with pytest.raises(ValueError):
        next_domain(model, "init_t", "process")


def test_policies_build_one_stage_at_a_time() -> None:
    session = open_policy("allow httpd_t var_t:file read;")
    with pytest.raises(ValueError):
        advance_policy(session, "installed", 1000)
    assert session["stage"] == "declared"
    expanded = advance_policy(session, "expanded")
    assert expanded["stage"] == "expanded"
    with pytest.raises(ValueError):
        advance_policy(expanded, "declared")
    assert expanded["stage"] == "expanded"