import json

import pytest

from app.core.exceptions import BadRequestError
from app.ingestion.parsers import normalise_header, parse_csv, parse_json, parse_text


def test_normalise_header():
    assert normalise_header("  Source IP ") == "source_ip"
    assert normalise_header("@timestamp") == "timestamp"
    assert normalise_header("Bytes-Out (B)") == "bytes_out_b"


def test_csv_basic_and_header_normalisation():
    recs, rej = parse_csv("Timestamp, Source IP ,USER\n2026-03-10T08:00:00Z,1.2.3.4,alice\n", 100)
    assert rej == []
    assert recs[0].row_number == 1
    assert recs[0].data == {"timestamp": "2026-03-10T08:00:00Z", "source_ip": "1.2.3.4", "user": "alice"}


def test_csv_bom_semicolon_tab_pipe_delimiters():
    for d in (";", "\t", "|"):
        recs, _ = parse_csv(f"a{d}b\n1{d}2\n", 10)
        assert recs[0].data == {"a": "1", "b": "2"}


def test_csv_quoted_comma_and_multiline_field():
    recs, _ = parse_csv('a,b\n"x, y","line1\nline2"\n', 10)
    assert recs[0].data == {"a": "x, y", "b": "line1\nline2"}


def test_csv_blank_lines_skipped_but_numbering_kept():
    recs, _ = parse_csv("a,b\n1,2\n\n3,4\n", 10)
    assert [r.row_number for r in recs] == [1, 3]


def test_csv_short_rows_padded_long_rows_rejected():
    recs, rej = parse_csv("a,b,c\n1,2\n1,2,3,4\n", 10)
    assert recs[0].data == {"a": "1", "b": "2"}
    assert [r.row_number for r in rej] == [2]


def test_csv_duplicate_and_empty_headers():
    recs, _ = parse_csv("a,a,,b\n1,2,3,4\n", 10)
    assert recs[0].data == {"a": "1", "a_2": "2", "b": "4"}


def test_csv_errors():
    with pytest.raises(BadRequestError):
        parse_csv("", 10)
    with pytest.raises(BadRequestError):
        parse_csv(",,,\n1,2,3\n", 10)
    with pytest.raises(BadRequestError):
        parse_csv(",".join(f"c{i}" for i in range(101)) + "\n", 10)


def test_csv_row_limit():
    text = "a\n" + "\n".join(str(i) for i in range(11)) + "\n"
    with pytest.raises(BadRequestError, match="more than the allowed 10"):
        parse_csv(text, 10)
    assert len(parse_csv(text, 11)[0]) == 11


def test_json_array_and_wrapped():
    arr = json.dumps([{"a": 1}, {"a": 2}])
    assert [r.data["a"] for r in parse_json(arr, 10)[0]] == [1, 2]
    for key in ("events", "logs", "records", "data", "items"):
        recs, _ = parse_json(json.dumps({key: [{"a": 1}]}), 10)
        assert recs[0].data == {"a": 1}


def test_json_single_object():
    recs, _ = parse_json('{"timestamp": "x", "user": "u"}', 10)
    assert len(recs) == 1


def test_json_flattens_nested_objects():
    recs, _ = parse_json('[{"source": {"ip": "1.2.3.4"}, "Event": {"user": {"name": "bob"}}, "tags": [1,2]}]', 10)
    d = recs[0].data
    assert d["source_ip"] == "1.2.3.4" and d["event_user_name"] == "bob" and d["tags"] == "[1, 2]"


def test_json_non_object_items_rejected():
    recs, rej = parse_json('[{"a":1}, 5, "x", null]', 10)
    assert len(recs) == 1 and [r.row_number for r in rej] == [2, 3, 4]


def test_ndjson():
    text = '{"a": 1}\n{"a": 2}\n\nnot json\n{"a": 4}\n'
    recs, rej = parse_json(text, 10)
    assert [r.data["a"] for r in recs] == [1, 2, 4]
    assert len(rej) == 1 and "invalid JSON" in rej[0].reason


def test_invalid_json_errors():
    with pytest.raises(BadRequestError):
        parse_json("{not valid", 10)
    with pytest.raises(BadRequestError):
        parse_json("[1,2", 10)
    with pytest.raises(BadRequestError):
        parse_json("42", 10)


def test_json_deep_nesting_does_not_crash():
    with pytest.raises(BadRequestError):
        parse_json("[" * 100000 + "]" * 100000, 10)


def test_json_row_limit():
    with pytest.raises(BadRequestError):
        parse_json(json.dumps([{"a": i} for i in range(11)]), 10)


def test_parse_text_dispatch():
    assert parse_text("a\n1\n", "csv", 5)[0]
    with pytest.raises(BadRequestError):
        parse_text("x", "xml", 5)
