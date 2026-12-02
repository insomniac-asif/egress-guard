"""Directory traversal failures must remain visible in scan results."""

import errno
import os

from egress_guard import ast_guard


def test_walk_error_is_retained_and_strict_cli_fails(monkeypatch, tmp_path, capsys):
    unreadable = tmp_path / "unreadable-child"

    def fake_walk(root, onerror=None):
        yield root, [unreadable.name], []
        if onerror is not None:
            onerror(PermissionError(errno.EACCES, "permission denied", str(unreadable)))

    monkeypatch.setattr(ast_guard.os, "walk", fake_walk)

    result = ast_guard.scan_tree(str(tmp_path))
    assert result.offenders == ()
    assert result.files_scanned == 0
    assert len(result.parse_failures) == 1
    failure = result.parse_failures[0]
    assert failure.path == str(unreadable)
    assert failure.message == "unreadable directory: permission denied"
    assert str(unreadable) not in failure.message

    assert ast_guard.main([str(tmp_path)]) == 0
    assert "COULD NOT BE PARSED" in capsys.readouterr().out
    assert ast_guard.main([str(tmp_path), "--strict"]) == 1
    assert "COULD NOT BE PARSED" in capsys.readouterr().err


def test_readable_empty_child_remains_clean(monkeypatch, tmp_path):
    empty_child = tmp_path / "empty-child"

    def fake_walk(root, onerror=None):
        yield root, [empty_child.name], []
        yield os.fspath(empty_child), [], []

    monkeypatch.setattr(ast_guard.os, "walk", fake_walk)

    result = ast_guard.scan_tree(str(tmp_path))
    assert result.offenders == ()
    assert result.parse_failures == ()
    assert result.files_scanned == 0
    assert result.ok is True
