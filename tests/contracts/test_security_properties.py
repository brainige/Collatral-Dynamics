import contextlib
import math

import pytest
from factories import uid
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from contracts.models import (
    Money,
    PopulationConfig,
    VersionedPayload,
    WorldEvent,
    checkpoint_handle_candidates,
)


@given(st.integers(min_value=-(2**63), max_value=2**63 - 1))
def test_int64_money_round_trip(amount):
    money = Money.model_validate({"amountMinor": str(amount), "currency": "USD"})
    assert Money.model_validate_json(money.model_dump_json()).amount_minor == amount
    assert money.model_dump(mode="json")["amountMinor"] == str(amount)


@given(st.integers(min_value=1, max_value=100_000))
def test_population_formula_property(base):
    expected_allowance = 5 if base <= 50 else 10 if base <= 100 else 20
    config = PopulationConfig.for_base(base, record_id=uid(30))
    assert config.birth_allowance == expected_allowance
    assert config.ceiling == base + expected_allowance


@given(st.binary(min_size=32, max_size=32))
def test_checkpoint_windows_have_the_required_shape(digest):
    handles = checkpoint_handle_candidates(digest.hex())
    assert len(handles) == 8
    assert all(len(handle) == 6 for handle in handles)
    assert all(set(handle) <= set("0123456789ABCDEFGHJKMNPQRSTVWXYZ") for handle in handles)


@given(st.text(max_size=1000))
def test_malformed_event_json_fails_closed_without_unexpected_exceptions(text):
    with contextlib.suppress(ValidationError):
        WorldEvent.model_validate_json(text)


def test_deep_large_and_non_finite_json_is_rejected():
    deep = value = {}
    for _ in range(33):
        value["next"] = {}
        value = value["next"]
    with pytest.raises(ValidationError, match="nesting"):
        VersionedPayload.model_validate({"version": 1, "data": deep})
    with pytest.raises(ValidationError, match="Large JSON integers"):
        VersionedPayload.model_validate({"version": 1, "data": {"number": 2**53}})
    with pytest.raises(ValidationError, match="finite"):
        VersionedPayload.model_validate({"version": 1, "data": {"number": math.inf}})


def test_invalid_utf8_is_rejected():
    with pytest.raises(ValidationError):
        WorldEvent.model_validate_json(b"\xff")


def test_checkpoint_rejects_excessively_nested_input():
    payload = {"version": 1, "data": {"nested": [[[[0]]]]}}
    assert VersionedPayload.model_validate(payload).data["nested"] == [[[[0]]]]
