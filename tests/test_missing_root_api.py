from egress_guard import background_scan as bs


def test_scan_tree_records_a_missing_root(tmp_path):
    missing_root = tmp_path / "missing"

    result = bs.scan_tree(str(missing_root))

    assert result.offenders == ()
    assert result.files_scanned == 0
    assert result.parse_failures == (
        bs.ParseFailure(str(missing_root), "no such path"),
    )
    assert result.ok is True


def test_scan_tree_accepts_an_empty_directory(tmp_path):
    empty_root = tmp_path / "empty"
    empty_root.mkdir()

    result = bs.scan_tree(str(empty_root))

    assert result == bs.ScanResult()
    assert result.ok is True
