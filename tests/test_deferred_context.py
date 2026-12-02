"""Public contexts cover immediate expressions, not deferred callable bodies.

All inputs are fictional source strings that are parsed without being executed.
"""

from textwrap import indent

import pytest

from egress_guard import ast_guard


@pytest.mark.parametrize(
    "definition, invocation, body_line",
    [
        ("def deferred():\n    hosted_reply('deferred')", "deferred()", 4),
        ("async def deferred():\n    hosted_reply('deferred')", "await deferred()", 4),
        ("deferred = lambda: hosted_reply('deferred')", "deferred()", 3),
    ],
    ids=["function", "async-function", "lambda"],
)
def test_definition_context_does_not_cover_deferred_body(
    definition, invocation, body_line
):
    source = (
        "async def poll_worker():\n"
        "    with public_context():\n"
        + indent(definition, "        ")
        + "\n    " + invocation + "\n"
    )

    assert ast_guard.scan_source(source, "deferred.py") == [
        ast_guard.Offender("deferred.py", body_line, "poll_worker", "hosted_reply")
    ]


@pytest.mark.parametrize("context", ["with", "async with"])
def test_deferred_body_can_open_its_own_context_without_leaking_to_siblings(context):
    source = (
        "async def poll_worker():\n"
        f"    {context} public_context():\n"
        "        hosted_reply('immediate')\n"
        "        async def deferred():\n"
        "            hosted_reply('before inner context')\n"
        f"            {context} public_context():\n"
        "                hosted_reply('inside inner context')\n"
        "            hosted_reply('after inner context')\n"
        "    await deferred()\n"
        "    hosted_reply('after outer context')\n"
    )

    assert ast_guard.scan_source(source, "deferred.py") == [
        ast_guard.Offender("deferred.py", line, "poll_worker", "hosted_reply")
        for line in (5, 8, 10)
    ]


@pytest.mark.parametrize("definition", ["def", "async def"])
def test_definition_expressions_keep_the_enclosing_context(definition):
    source = (
        "def poll_worker():\n"
        "    with public_context():\n"
        "        @decorate(hosted_reply('decorator'))\n"
        f"        {definition} deferred(\n"
        "            value: hosted_reply('annotation') = hosted_reply('default'),\n"
        "            *, option=hosted_reply('keyword default'),\n"
        "        ) -> hosted_reply('return annotation'):\n"
        "            hosted_reply('deferred')\n"
        "    def sibling(value=hosted_reply('outside default')):\n"
        "        pass\n"
    )

    assert ast_guard.scan_source(source, "deferred.py") == [
        ast_guard.Offender("deferred.py", line, "poll_worker", "hosted_reply")
        for line in (8, 9)
    ]


def test_lambda_defaults_keep_the_enclosing_context():
    source = (
        "def poll_worker():\n"
        "    with public_context():\n"
        "        deferred = lambda value=hosted_reply('default'): hosted_reply('body')\n"
        "    sibling = lambda value=hosted_reply('outside default'): local_reply(value)\n"
        "    deferred()\n"
    )

    assert ast_guard.scan_source(source, "deferred.py") == [
        ast_guard.Offender("deferred.py", line, "poll_worker", "hosted_reply")
        for line in (3, 4)
    ]


def test_each_nested_callable_resets_a_reopened_public_context():
    source = (
        "def poll_worker():\n"
        "    with public_context():\n"
        "        def deferred():\n"
        "            with public_context():\n"
        "                callback = lambda: hosted_reply('deferred again')\n"
        "            return callback\n"
        "    deferred()()\n"
    )

    assert ast_guard.scan_source(source, "deferred.py") == [
        ast_guard.Offender("deferred.py", 5, "poll_worker", "hosted_reply")
    ]
