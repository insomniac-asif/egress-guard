"""Loop classification stays in one lexical scope; inputs are never executed."""

from textwrap import indent

import pytest

from egress_guard.ast_guard import scan_source


@pytest.mark.parametrize("outer_kind", ["def", "async def"])
@pytest.mark.parametrize("nested_scope", [
    "def helper():\n    while True:\n        pass\n",
    "async def helper():\n    while True:\n        pass\n",
    "class Local:\n    while 1:\n        pass\n",
    "class Local:\n    def helper(self):\n        while True:\n            pass\n",
], ids=["function", "async-function", "class-body", "class-method"])
def test_ordinary_outer_does_not_inherit_nested_loop(outer_kind, nested_scope):
    source = (
        f"{outer_kind} ordinary():\n"
        + indent(nested_scope, "    ")
        + "    hosted_reply('outer')\n"
    )
    assert scan_source(source, "scope.py") == []


@pytest.mark.parametrize(("nested_scope", "function"), [
    ("def helper():\n    while True:\n        hosted_reply('inner')\n", "helper"),
    ("async def helper():\n    while 1:\n        hosted_reply('inner')\n", "helper"),
    ("class Local:\n    def helper(self):\n        while True:\n"
     "            hosted_reply('inner')\n", "helper"),
    ("def poll_worker():\n    hosted_reply('inner')\n", "poll_worker"),
], ids=["function", "async-function", "class-method", "named-worker"])
def test_nested_background_function_is_scanned_independently(nested_scope, function):
    source = (
        "def ordinary():\n"
        + indent(nested_scope, "    ")
        + "    hosted_reply('outer')\n"
    )
    offenders = scan_source(source, "scope.py")
    assert [(o.function, o.called) for o in offenders] == [(function, "hosted_reply")]


@pytest.mark.parametrize("condition", ["True", "1"])
@pytest.mark.parametrize("enclosing_block", [False, True], ids=["direct", "if-body"])
def test_own_loop_is_found_after_nested_scopes(condition, enclosing_block):
    source = (
        "def ordinary():\n"
        "    def helper():\n"
        "        pass\n"
        "    async def another():\n"
        "        pass\n"
        "    class Local:\n"
        "        pass\n"
        "    callback = lambda: None\n"
    )
    loop = f"while {condition}:\n    hosted_reply('direct')\n"
    if enclosing_block:
        loop = "if ready:\n" + indent(loop, "    ")
    source += indent(loop, "    ")
    offenders = scan_source(source, "scope.py")
    assert [(o.function, o.called) for o in offenders] == [("ordinary", "hosted_reply")]
