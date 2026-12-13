import pytest
from factories import (
    claim_payload,
    grant_payload,
    memory_payload,
    person_payload,
    uid,
    web_evidence_payload,
    world_event_payload,
)
from pydantic import TypeAdapter, ValidationError

from contracts.models import (
    Claim,
    EvidenceRef,
    MemoryRecord,
    PersonState,
    PrivateDataGrant,
    WorldEvent,
    assert_claim_supported,
    assert_grant_allows,
    assert_memory_sources,
    assert_unique_memory_packs,
    can_access_memory,
    evidence_digest,
)


def _memory_authority(*event_ids, privacy="STANDARD", trust="ENGINE"):
    return {
        "source_privacy": dict.fromkeys(event_ids, privacy),
        "source_trust": dict.fromkeys(event_ids, trust),
    }


def _claim_authority(claim, privacy="STANDARD", trust="WEB"):
    digests = [evidence_digest(ref) for ref in claim.evidence_refs]
    return {
        "verified_evidence_digests": set(digests),
        "evidence_privacy": dict.fromkeys(digests, privacy),
        "evidence_trust": dict.fromkeys(digests, trust),
    }


def test_person_state_preserves_versioned_identity_and_inventory():
    person = PersonState.model_validate(person_payload())
    assert person.life_status == "ALIVE"
    assert person.memory_pack_id == uid(104)
    assert person.inventory[0].quantity == 2
    dumped = person.model_dump(mode="json")
    assert dumped["personId"] == uid(100)
    assert dumped["traitSetRef"] == uid(102)
    assert dumped["externalProfileRef"] == uid(103)
    assert dumped["identityVersion"] == 1
    assert dumped["traits"] == {"OPENNESS": 70}
    assert dumped["identityHistory"][0]["traitsVersion"] == 1


def test_identity_history_must_reach_the_current_revision():
    payload = person_payload()
    payload["traitsVersion"] = 2
    with pytest.raises(ValidationError, match="current revision"):
        PersonState.model_validate(payload)


def test_life_status_and_death_times_stay_consistent():
    with pytest.raises(ValidationError, match="deathSimTimeUs"):
        PersonState.model_validate(person_payload() | {"deathSimTimeUs": "1"})
    with pytest.raises(ValidationError, match="deathSimTimeUs"):
        PersonState.model_validate(person_payload() | {"lifeStatus": "DEAD"})
    with pytest.raises(ValidationError, match="deathSimTimeUs"):
        PersonState.model_validate(
            person_payload() | {"lifeStatus": "DEAD", "birthSimTimeUs": "10", "deathSimTimeUs": "9"}
        )
    removed = PersonState.model_validate(person_payload() | {"lifeStatus": "REMOVED_BY_USER"})
    assert removed.life_status == "REMOVED_BY_USER"


def test_each_living_record_has_an_independent_memory_pack():
    first = PersonState.model_validate(person_payload())
    second = PersonState.model_validate(person_payload() | {"personId": uid(101)})
    with pytest.raises(ValueError, match="memoryPackId"):
        assert_unique_memory_packs([first, second])
    distinct = PersonState.model_validate(
        person_payload() | {"personId": uid(101), "memoryPackId": uid(105)}
    )
    assert_unique_memory_packs([first, distinct])


def test_memory_must_cite_only_sources_accepted_by_the_owner_in_the_same_world():
    memory = MemoryRecord.model_validate(memory_payload())
    assert_memory_sources(
        memory,
        owner_experience_ids={uid(1000)},
        accepted_information_event_ids=set(),
        world_id=uid(10),
        **_memory_authority(uid(1000)),
    )
    with pytest.raises(ValueError, match="another person's experience"):
        assert_memory_sources(
            memory,
            owner_experience_ids={uid(9999)},
            accepted_information_event_ids=set(),
            world_id=uid(10),
            **_memory_authority(uid(1000)),
        )
    information = MemoryRecord.model_validate(
        memory_payload()
        | {"sourceExperienceEventIds": [], "sourceInformationEventIds": [uid(2000)]}
    )
    with pytest.raises(ValueError, match="not accepted by its owner"):
        assert_memory_sources(
            information,
            owner_experience_ids=set(),
            accepted_information_event_ids=set(),
            world_id=uid(10),
            **_memory_authority(uid(2000)),
        )
    assert_memory_sources(
        information,
        owner_experience_ids=set(),
        accepted_information_event_ids={uid(2000)},
        world_id=uid(10),
        **_memory_authority(uid(2000)),
    )
    with pytest.raises(ValueError, match="world"):
        assert_memory_sources(
            information,
            owner_experience_ids=set(),
            accepted_information_event_ids={uid(2000)},
            world_id=uid(999),
            **_memory_authority(uid(2000)),
        )


def test_memory_inherits_private_provenance_and_never_upgrades_untrusted_sources():
    memory = MemoryRecord.model_validate(memory_payload())
    with pytest.raises(ValueError, match="PRIVATE_DERIVED"):
        assert_memory_sources(
            memory,
            owner_experience_ids={uid(1000)},
            accepted_information_event_ids=set(),
            world_id=uid(10),
            **_memory_authority(uid(1000), privacy="PRIVATE_SOURCE"),
        )
    with pytest.raises(ValueError, match="trust"):
        assert_memory_sources(
            memory,
            owner_experience_ids={uid(1000)},
            accepted_information_event_ids=set(),
            world_id=uid(10),
            **_memory_authority(uid(1000), trust="WEB"),
        )

    private = MemoryRecord.model_validate(
        memory_payload() | {"privacyClass": "PRIVATE_DERIVED", "trustSource": "MODEL"}
    )
    assert_memory_sources(
        private,
        owner_experience_ids={uid(1000)},
        accepted_information_event_ids=set(),
        world_id=uid(10),
        **_memory_authority(uid(1000), privacy="PRIVATE_SOURCE", trust="WEB"),
    )


def test_optional_memory_person_and_evidence_fields_can_be_omitted():
    person = person_payload()
    del person["deathSimTimeUs"]
    assert PersonState.model_validate(person).death_sim_time_us is None

    memory = memory_payload()
    del memory["summary"]
    del memory["lastRecalledSimTimeUs"]
    recalled = MemoryRecord.model_validate(memory)
    assert recalled.summary is None
    assert recalled.last_recalled_sim_time_us is None

    web = web_evidence_payload()
    del web["publisher"]
    source = TypeAdapter(EvidenceRef).validate_python(web)
    assert source.publisher is None
    assert source.title == "Synthetic source"
    assert source.region == "global"

    claim = claim_payload()
    del claim["uncertaintyNote"]
    assert Claim.model_validate(claim).uncertainty_note is None


def test_memory_recall_cannot_precede_formation():
    with pytest.raises(ValidationError, match="lastRecalledSimTimeUs"):
        MemoryRecord.model_validate(
            memory_payload() | {"formedSimTimeUs": "10", "lastRecalledSimTimeUs": "9"}
        )
    recalled = MemoryRecord.model_validate(memory_payload() | {"lastRecalledSimTimeUs": None})
    assert recalled.last_recalled_sim_time_us is None


def test_private_memory_is_not_shared_without_an_accepted_information_path():
    memory = MemoryRecord.model_validate(memory_payload())
    assert can_access_memory(memory, uid(100), set(), world_id=uid(10))
    assert not can_access_memory(memory, uid(100), set(), world_id=uid(999))
    assert not can_access_memory(memory, uid(101), set(), world_id=uid(10))
    assert not can_access_memory(memory, uid(101), {uid(2000)}, world_id=uid(10))
    mixed = MemoryRecord.model_validate(
        memory_payload() | {"sourceInformationEventIds": [uid(2000)]}
    )
    assert not can_access_memory(mixed, uid(101), {uid(2000)}, world_id=uid(10))
    shared_information = MemoryRecord.model_validate(
        memory_payload()
        | {"sourceExperienceEventIds": [], "sourceInformationEventIds": [uid(2000)]}
    )
    assert not can_access_memory(shared_information, uid(101), {uid(2000)}, world_id=uid(10))


def test_world_event_hash_and_random_context_are_verified():
    event = WorldEvent.model_validate(world_event_payload())
    assert event.sequence == 1
    assert event.random_draw_index == 0
    with pytest.raises(ValidationError):
        event.sequence = 2


def test_world_event_blocks_null_genesis_until_the_owner_selects_a_rule():
    with pytest.raises(ValidationError, match="previousEventHash"):
        WorldEvent.model_validate(world_event_payload() | {"previousEventHash": None})


def test_world_event_rejects_tampered_payload_and_partial_randomness():
    payload = world_event_payload()
    payload["payload"]["data"]["result"] = "changed"
    with pytest.raises(ValidationError, match="payloadHash"):
        WorldEvent.model_validate(payload)
    payload = world_event_payload()
    del payload["seedStreamId"]
    with pytest.raises(ValidationError, match="together"):
        WorldEvent.model_validate(payload)


def test_evidence_union_uses_an_explicit_discriminator():
    adapter = TypeAdapter(EvidenceRef)
    evidence = adapter.validate_python(web_evidence_payload())
    assert evidence.type == "WEB_SOURCE"
    with pytest.raises(ValidationError):
        adapter.validate_python(web_evidence_payload() | {"type": "UNKNOWN"})
    with pytest.raises(ValidationError):
        adapter.validate_python(web_evidence_payload() | {"url": "https://user@example.com/a"})


def test_user_input_evidence_has_exactly_one_source():
    adapter = TypeAdapter(EvidenceRef)
    base = {"type": "USER_INPUT", "privacyClass": "PRIVATE_SOURCE"}
    with pytest.raises(ValidationError):
        adapter.validate_python(base)
    with pytest.raises(ValidationError):
        adapter.validate_python(base | {"text": "synthetic", "attachmentId": uid(300)})
    assert adapter.validate_python(base | {"text": "synthetic"}).privacy_class == "PRIVATE_SOURCE"


def test_claim_status_cannot_disguise_missing_or_simulated_evidence():
    claim = Claim.model_validate(claim_payload())
    assert claim.status == "SUPPORTED"
    simulated = {
        "type": "SIMULATED_OPINION",
        "personId": uid(100),
        "runId": uid(11),
        "opinionScale": {"minimum": -100, "maximum": 100},
        "value": -60,
        "conversationId": uid(400),
    }
    with pytest.raises(ValidationError, match="non-simulated"):
        Claim.model_validate(claim_payload() | {"evidenceRefs": [simulated]})
    assert (
        Claim.model_validate(
            claim_payload() | {"status": "SIMULATED", "evidenceRefs": [simulated]}
        ).status
        == "SIMULATED"
    )
    with pytest.raises(ValidationError, match="uncertaintyNote"):
        Claim.model_validate(claim_payload() | {"status": "UNKNOWN", "evidenceRefs": []})


def test_supported_claim_needs_resolved_evidence_and_run_provenance():
    claim = Claim.model_validate(claim_payload())
    assert claim.source_run_ids == (uid(11),)
    authority = _claim_authority(claim)
    with pytest.raises(ValueError, match="verified evidence"):
        assert_claim_supported(claim, **authority | {"verified_evidence_digests": set()})
    assert_claim_supported(claim, **authority)
    simulated = {
        "type": "SIMULATED_OPINION",
        "personId": uid(100),
        "runId": uid(11),
        "opinionScale": {"minimum": -100, "maximum": 100},
        "value": -60,
        "conversationId": uid(400),
    }
    with pytest.raises(ValidationError, match="sourceRunIds"):
        Claim.model_validate(
            claim_payload()
            | {"status": "SIMULATED", "evidenceRefs": [simulated], "sourceRunIds": []}
        )


def test_claim_inherits_private_provenance_and_never_upgrades_untrusted_sources():
    claim = Claim.model_validate(claim_payload())
    authority = _claim_authority(claim)
    with pytest.raises(ValueError, match="PRIVATE_DERIVED"):
        assert_claim_supported(
            claim,
            **authority
            | {"evidence_privacy": {next(iter(authority["evidence_privacy"])): "PRIVATE_SOURCE"}},
        )
    engine_claim = Claim.model_validate(claim_payload() | {"trustSource": "ENGINE"})
    with pytest.raises(ValueError, match="trust"):
        assert_claim_supported(engine_claim, **_claim_authority(engine_claim))

    private = Claim.model_validate(claim_payload() | {"privacyClass": "PRIVATE_DERIVED"})
    assert_claim_supported(private, **_claim_authority(private, privacy="PRIVATE_SOURCE"))


def test_private_user_evidence_makes_a_claim_private_derived():
    private_input = {
        "type": "USER_INPUT",
        "text": "Synthetic private source",
        "privacyClass": "PRIVATE_SOURCE",
    }
    with pytest.raises(ValidationError, match="PRIVATE_DERIVED"):
        Claim.model_validate(claim_payload() | {"evidenceRefs": [private_input]})
    claim = Claim.model_validate(
        claim_payload() | {"evidenceRefs": [private_input], "privacyClass": "PRIVATE_DERIVED"}
    )
    assert claim.privacy_class == "PRIVATE_DERIVED"


def test_private_grant_is_bound_to_one_attachment_and_run():
    grant = PrivateDataGrant.model_validate(grant_payload())
    assert_grant_allows(
        grant,
        run_id=uid(11),
        source_attachment_id=uid(300),
        derived_content=True,
        at_time="2026-11-28T11:00:00Z",
    )
    with pytest.raises(ValueError, match="different run"):
        assert_grant_allows(
            grant,
            run_id=uid(999),
            source_attachment_id=uid(300),
            derived_content=True,
            at_time="2026-11-28T11:00:00Z",
        )


def test_revoked_or_derived_denied_grant_cannot_be_used():
    payload = grant_payload()
    payload["revokedAt"] = "2026-11-28T10:30:00Z"
    grant = PrivateDataGrant.model_validate(payload)
    with pytest.raises(ValueError, match="revoked"):
        assert_grant_allows(
            grant,
            run_id=uid(11),
            source_attachment_id=uid(300),
            derived_content=True,
            at_time="2026-11-28T11:00:00Z",
        )
    grant = PrivateDataGrant.model_validate(grant_payload() | {"allowDerivedContent": False})
    with pytest.raises(ValueError, match="Derived content"):
        assert_grant_allows(
            grant,
            run_id=uid(11),
            source_attachment_id=uid(300),
            derived_content=True,
            at_time="2026-11-28T11:00:00Z",
        )
