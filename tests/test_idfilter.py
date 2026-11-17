import pytest

from can_remote.idfilter import IdFilter, IdFilterError, IdRange


def test_single_ids_take_their_kind_from_their_size():
    f = IdFilter.parse(["0x200, 0x18EF00F9"])
    assert f.allows(0x200, False)
    assert not f.allows(0x200, True)  # same number, different frame
    assert f.allows(0x18EF00F9, True)
    assert not f.allows(0x18EF00F9, False)
    assert not f.allows(0x201, False)


def test_ranges_are_inclusive():
    f = IdFilter.parse(["0x700-0x7FF"])
    assert f.allows(0x700, False) and f.allows(0x7FF, False)
    assert not f.allows(0x6FF, False)
    assert not f.allows(0x800, True)


def test_explicit_kind_prefix():
    f = IdFilter.parse(["ext:0x100", "std:0x10-0x1F"])
    assert f.allows(0x100, True) and not f.allows(0x100, False)
    assert f.allows(0x15, False) and not f.allows(0x15, True)


def test_range_crossing_11_bits_is_extended():
    assert IdRange.parse("0x700-0x900") == IdRange(0x700, 0x900, True)


def test_empty_filter_allows_nothing():
    f = IdFilter()
    assert len(f) == 0
    assert not f.allows(0x1, False)


@pytest.mark.parametrize("entry", [
    "100",            # no 0x: could be read as decimal
    "0xZZ",
    "0x200-0x100",    # backwards
    "std:0x800",      # above 11 bits
    "0x20000000",     # above 29 bits
    "foo:0x100",
])
def test_bad_entries_are_rejected(entry):
    with pytest.raises(IdFilterError):
        IdFilter.parse([entry])


def test_file_with_comments(tmp_path):
    path = tmp_path / "allow.txt"
    path.write_text(
        "# BMS bench client IDs\n"
        "0x200          # heartbeat\n"
        "\n"
        "0x18EF00F9, ext:0x123\n",
        encoding="utf-8",
    )
    f = IdFilter.from_file(path)
    assert str(f) == "std:0x200, ext:0x18EF00F9, ext:0x123"
