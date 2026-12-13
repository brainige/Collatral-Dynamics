import pytest
from factories import checkpoint_payload, uid
from pydantic import ValidationError

from contracts.models import (
    CheckpointRef,
    Money,
    PopulationConfig,
    allocate_checkpoint_handle,
    apply_population_delta,
    checkpoint_handle,
)


def test_checkpoint_round_trip_uses_camel_case_and_decimal_int64_strings():
    payload = checkpoint_payload()
    payload["sequence"] = str(2**63 - 1)
    payload["simTimeUs"] = str(-(2**63))

    checkpoint = CheckpointRef.model_validate(payload)

    dumped = checkpoint.model_dump(mode="json")
    assert dumped["checkpointId"] == "000000"
    assert dumped["createdAt"] == "2026-11-28T10:00:00.000000Z"
    assert dumped["sequence"] == str(2**63 - 1)
    assert dumped["simTimeUs"] == str(-(2**63))
    assert "content_digest" not in dumped
    assert CheckpointRef.model_validate_json(checkpoint.model_dump_json()) == checkpoint


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sequence", 1.5),
        ("sequence", True),
        ("sequence", str(2**63)),
        ("simTimeUs", str(-(2**63) - 1)),
        ("createdAt", "2026-11-28T10:00:00+00:00"),
        ("createdAt", "2026-11-28 10:00:00Z"),
        ("contentDigest", "f" * 64),
        ("storageSizeBytes", -1),
        ("storageSizeBytes", 2**53),
    ],
)
def test_checkpoint_rejects_invalid_boundary_values(field, value):
    payload = checkpoint_payload()
    payload[field] = value
    with pytest.raises(ValidationError):
        CheckpointRef.model_validate(payload)


def test_unknown_fields_are_rejected():
    payload = checkpoint_payload()
    payload["unexpected"] = None
    with pytest.raises(ValidationError, match="unexpected"):
        CheckpointRef.model_validate(payload)


def test_external_validation_rejects_python_field_names():
    with pytest.raises(ValidationError):
        Money.model_validate({"amount_minor": "125", "currency": "USD"})


def test_future_major_contract_version_is_rejected():
    payload = checkpoint_payload()
    payload["contractVersion"] = "2.0.0"
    with pytest.raises(ValidationError, match="Unsupported contract major"):
        CheckpointRef.model_validate(payload)


@pytest.mark.parametrize("amount", [1.25, 125, "-0", "01", str(2**63), str(-(2**63) - 1)])
def test_money_rejects_non_canonical_or_out_of_range_amounts(amount):
    with pytest.raises(ValidationError):
        Money.model_validate({"amountMinor": amount, "currency": "USD"})


def test_money_uses_decimal_strings_for_signed_int64_values():
    money = Money.model_validate({"amountMinor": "125", "currency": "USD"})
    assert money.model_dump(mode="json") == {"amountMinor": "125", "currency": "USD"}


@pytest.mark.parametrize("currency", ["USD", "INR", "XCG", "ZWG", "XAD", "XAU", "XTS", "XXX"])
def test_money_accepts_current_iso_list_one_codes_including_special_codes(currency):
    money = Money.model_validate({"amountMinor": "125", "currency": currency})
    assert money.currency == currency


@pytest.mark.parametrize("currency", ["ZZZ", "ZWL", "usd", "USD ", "US", "USDD"])
def test_money_rejects_unassigned_historical_or_malformed_currency_codes(currency):
    with pytest.raises(ValidationError):
        Money.model_validate({"amountMinor": "125", "currency": currency})


@pytest.mark.parametrize(
    ("base", "allowance", "ceiling"),
    [
        (1, 5, 6),
        (25, 5, 30),
        (50, 5, 55),
        (51, 10, 61),
        (100, 10, 110),
        (101, 20, 121),
        (1000, 20, 1020),
        (1001, 20, 1021),
        (10000, 20, 10020),
    ],
)
def test_population_formula(base, allowance, ceiling):
    config = PopulationConfig.for_base(base, record_id=uid(30))
    assert config.base_population == base
    assert config.birth_allowance == allowance
    assert config.ceiling == ceiling


@pytest.mark.parametrize("base", [0, -1, 2**53, 2**53 - 20])
def test_population_rejects_values_outside_the_safe_integer_ceiling(base):
    with pytest.raises(ValueError):
        PopulationConfig.for_base(base, record_id=uid(30))


def _pre_change_checkpoint():
    return CheckpointRef.model_validate(checkpoint_payload() | {"kind": "PRE_CHANGE"})


def test_base_change_requires_current_revision_and_a_pre_change_checkpoint():
    config = PopulationConfig.for_base(25, record_id=uid(30))
    transition = config.change_base(
        51,
        living_population=61,
        expected_revision=0,
        world_id=uid(10),
        run_id=uid(11),
        pre_change_checkpoint=_pre_change_checkpoint(),
    )
    changed = transition.config
    event = transition.event
    assert changed.id == config.id
    assert changed.revision == 1
    assert changed.ceiling == 61
    assert event.old_base_population == 25
    assert event.new_base_population == 51
    assert event.new_birth_allowance == 10
    assert event.new_ceiling == changed.ceiling
    assert transition.pre_change_checkpoint.kind == "PRE_CHANGE"
    with pytest.raises(ValueError, match="REVISION_CONFLICT"):
        config.change_base(
            51,
            living_population=61,
            expected_revision=1,
            world_id=uid(10),
            run_id=uid(11),
            pre_change_checkpoint=_pre_change_checkpoint(),
        )
    with pytest.raises(ValueError, match="PRE_CHANGE"):
        config.change_base(
            51,
            living_population=61,
            expected_revision=0,
            world_id=uid(10),
            run_id=uid(11),
            pre_change_checkpoint=CheckpointRef.model_validate(checkpoint_payload()),
        )
    with pytest.raises(ValueError, match="living population"):
        config.with_base(51, living_population=62)
    with pytest.raises(ValueError, match="living population"):
        config.with_base(1, living_population=21)


def test_population_deltas_enforce_one_shared_living_ceiling():
    config = PopulationConfig.for_base(25, record_id=uid(30))
    assert apply_population_delta(config, living_population=25, delta=5) == 30
    with pytest.raises(ValueError, match="POPULATION_CEILING"):
        apply_population_delta(config, living_population=30, delta=1)
    with pytest.raises(ValueError, match="POPULATION_CEILING"):
        apply_population_delta(config, living_population=25, delta=6)
    assert apply_population_delta(config, living_population=30, delta=-1) == 29
    assert apply_population_delta(config, living_population=29, delta=1) == 30
    with pytest.raises(ValueError, match="negative"):
        apply_population_delta(config, living_population=0, delta=-1)


@pytest.mark.parametrize(
    "kind",
    ["DAY_GATE", "SLICE", "CHAT_TURN", "MANUAL", "PRE_CHANGE", "PRE_RESTORE", "PRE_SEARCH"],
)
def test_checkpoint_accepts_only_the_approved_kinds(kind):
    assert CheckpointRef.model_validate(checkpoint_payload() | {"kind": kind}).kind == kind


@pytest.mark.parametrize("kind", ["INITIAL", "AUTO", "CHECKPOINT", "UNDO"])
def test_checkpoint_rejects_unapproved_legacy_kinds(kind):
    with pytest.raises(ValidationError):
        CheckpointRef.model_validate(checkpoint_payload() | {"kind": kind})


def test_checkpoint_handle_uses_non_overlapping_thirty_bit_windows():
    assert checkpoint_handle("0" * 64, 0) == "000000"
    assert checkpoint_handle("f" * 64, 0) == "ZZZZZZ"
    assert checkpoint_handle("f" * 64, 7) == "ZZZZZZ"
    with pytest.raises(ValueError):
        checkpoint_handle("0" * 64, 8)


def test_checkpoint_collision_moves_to_the_next_window():
    first = "fffffffc" + "0" * 56
    assert checkpoint_handle(first, 0) == "ZZZZZZ"
    assert allocate_checkpoint_handle(first, {"ZZZZZZ"}) == "000000"
    with pytest.raises(ValueError, match=r"^CHECKPOINT_ID_EXHAUSTED$"):
        allocate_checkpoint_handle("f" * 64, {"ZZZZZZ"})


def test_checkpoint_reference_rejects_a_handle_not_derived_from_its_digest():
    payload = checkpoint_payload()
    payload["checkpointId"] = "111111"
    with pytest.raises(ValidationError, match="checkpointId"):
        CheckpointRef.model_validate(payload)


def test_ids_are_opaque_uuid_strings():
    payload = checkpoint_payload()
    payload["worldId"] = "Alice's personal id"
    with pytest.raises(ValidationError):
        CheckpointRef.model_validate(payload)
    payload = checkpoint_payload()
    payload["worldId"] = uid(0)
    assert CheckpointRef.model_validate(payload).world_id == uid(0)
