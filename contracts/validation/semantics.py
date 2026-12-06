"""Declarative cross-field rules shared with generated JSON Schemas."""

from contracts.validation.safe_json import _credential_text_patterns


def _when(condition: dict[str, object], consequence: dict[str, object]) -> dict[str, object]:
    return {
        "if": {"properties": condition, "required": list(condition)},
        "then": consequence,
    }


def _private_value() -> dict[str, object]:
    return {"enum": ["PRIVATE_SOURCE", "PRIVATE_DERIVED"]}


def _claim_rules() -> list[dict[str, object]]:
    simulated = "#/$defs/SimulatedOpinionEvidence"
    private_input = {
        "properties": {"type": {"const": "USER_INPUT"}, "privacyClass": _private_value()},
        "required": ["type", "privacyClass"],
    }
    return [
        {"properties": {"sourceRunIds": {"uniqueItems": True}}},
        _when(
            {"status": {"const": "SUPPORTED"}},
            {
                "properties": {
                    "evidenceRefs": {
                        "minItems": 1,
                        "not": {"items": {"$ref": simulated}},
                    }
                }
            },
        ),
        _when(
            {"status": {"const": "SIMULATED"}},
            {"properties": {"evidenceRefs": {"minItems": 1, "items": {"$ref": simulated}}}},
        ),
        _when(
            {"status": {"enum": ["PENDING", "UNVERIFIED", "UNKNOWN"]}},
            {
                "properties": {"uncertaintyNote": {"type": "string", "minLength": 1}},
                "required": ["uncertaintyNote"],
            },
        ),
        {
            "if": {
                "properties": {"evidenceRefs": {"contains": private_input}},
                "required": ["evidenceRefs"],
            },
            "then": {"properties": {"privacyClass": {"const": "PRIVATE_DERIVED"}}},
        },
    ]


def _export_rules() -> list[dict[str, object]]:
    standard_artifacts = {
        "items": {
            "properties": {"privacyClass": {"const": "STANDARD"}},
            "required": ["privacyClass"],
        }
    }
    imported_review = _when(
        {"trustSource": {"const": "IMPORT"}},
        {
            "properties": {"reviewedImportProjection": {"const": True}},
            "required": ["reviewedImportProjection"],
        },
    )
    return [
        _when(
            {"containsPrivateData": {"const": True}},
            {
                "properties": {
                    "includedArtifacts": {
                        "contains": {
                            "properties": {"privacyClass": _private_value()},
                            "required": ["privacyClass"],
                        }
                    }
                }
            },
        ),
        _when(
            {"containsPrivateData": {"const": False}},
            {"properties": {"includedArtifacts": standard_artifacts}},
        ),
        _when(
            {"mode": {"const": "SAFE"}},
            {
                "properties": {
                    "includedArtifacts": {
                        "items": {
                            "properties": {"privacyClass": {"const": "STANDARD"}},
                            "required": ["privacyClass"],
                            "allOf": [imported_review],
                        }
                    },
                    "completePrivateApprovalId": {"type": "null"},
                }
            },
        ),
        _when(
            {"mode": {"const": "COMPLETE_PRIVATE"}},
            {
                "properties": {"completePrivateApprovalId": {"type": "string", "format": "uuid"}},
                "required": ["completePrivateApprovalId"],
            },
        ),
        _when(
            {"matureContentFilter": {"const": "INCLUDE_WITH_ACKNOWLEDGEMENT"}},
            {
                "properties": {
                    "matureContentAcknowledgementId": {"type": "string", "format": "uuid"}
                },
                "required": ["matureContentAcknowledgementId"],
            },
        ),
        _when(
            {"matureContentFilter": {"const": "EXCLUDE"}},
            {"properties": {"matureContentAcknowledgementId": {"type": "null"}}},
        ),
    ]


def _replay_rules() -> list[dict[str, object]]:
    return [
        _when(
            {"status": {"const": "EXACT_AVAILABLE"}},
            {
                "properties": {
                    "requiredArtifacts": {
                        "items": {
                            "properties": {
                                "present": {"const": True},
                                "hashMatches": {"const": True},
                            },
                            "required": ["present", "hashMatches"],
                        }
                    },
                    "missingItems": {"maxItems": 0},
                }
            },
        ),
        _when(
            {"status": {"const": "EXACT_UNAVAILABLE"}},
            {
                "anyOf": [
                    {"properties": {"missingItems": {"minItems": 1}}},
                    {
                        "properties": {
                            "requiredArtifacts": {
                                "contains": {
                                    "properties": {"present": {"const": False}},
                                    "required": ["present"],
                                }
                            }
                        }
                    },
                    {
                        "properties": {
                            "requiredArtifacts": {
                                "contains": {
                                    "properties": {"hashMatches": {"const": False}},
                                    "required": ["hashMatches"],
                                }
                            }
                        }
                    },
                ]
            },
        ),
    ]


def _person_rules() -> list[dict[str, object]]:
    return [
        {
            "properties": {
                "traits": {
                    "propertyNames": {"pattern": "^[A-Z][A-Z0-9_]{0,99}$"},
                    "additionalProperties": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 100,
                    },
                },
                "needs": {
                    "propertyNames": {"pattern": "^[a-z][a-z0-9_]{0,99}$"},
                    "additionalProperties": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 100,
                    },
                },
                "relationships": {
                    "additionalProperties": False,
                    "propertyNames": {"not": {"const": "00000000-0000-0000-0000-000000000000"}},
                    "patternProperties": {
                        "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$": {
                            "type": "integer",
                            "minimum": -100,
                            "maximum": 100,
                        }
                    },
                },
            }
        },
        _when(
            {"lifeStatus": {"const": "DEAD"}},
            {
                "properties": {"deathSimTimeUs": {"type": "string"}},
                "required": ["deathSimTimeUs"],
            },
        ),
        _when(
            {"lifeStatus": {"enum": ["ALIVE", "REMOVED_BY_USER"]}},
            {"properties": {"deathSimTimeUs": {"type": "null"}}},
        ),
    ]


def _tool_result_rules() -> list[dict[str, object]]:
    return [
        _when(
            {"status": {"const": "APPLIED"}},
            {
                "properties": {
                    "resultingEventIds": {"minItems": 1},
                    "errorCode": {"type": "null"},
                    "failedInvariant": {"type": "null"},
                }
            },
        ),
        _when(
            {"status": {"enum": ["REJECTED", "CORRECTION_REQUIRED", "FAILED"]}},
            {
                "properties": {
                    "resultingEventIds": {"maxItems": 0},
                    "errorCode": {"type": "string", "minLength": 1},
                    "failedInvariant": {"type": "string", "minLength": 1},
                },
                "required": ["errorCode", "failedInvariant"],
            },
        ),
    ]


def _llm_rules() -> list[dict[str, object]]:
    return [
        _when(
            {"status": {"const": "ACCEPTED"}},
            {
                "properties": {
                    "parsedResponse": {"not": {"type": "null"}},
                    "completedAt": {"type": "string"},
                    "durationMs": {"type": "integer", "minimum": 0},
                },
                "required": ["parsedResponse", "completedAt", "durationMs"],
            },
        ),
        _when(
            {"status": {"enum": ["REJECTED", "RETRIED", "FAILED", "TIMED_OUT"]}},
            {
                "anyOf": [
                    {
                        "properties": {"providerErrorClass": {"type": "string", "minLength": 1}},
                        "required": ["providerErrorClass"],
                    },
                    {"properties": {"validationErrors": {"minItems": 1}}},
                ]
            },
        ),
        {
            "properties": {
                "model": {
                    "not": {
                        "anyOf": [
                            {"pattern": pattern}
                            for pattern in _credential_text_patterns(provider=True)
                        ]
                    }
                }
            }
        },
    ]


def _api_error_rules() -> list[dict[str, object]]:
    return [
        {
            "if": {
                "properties": {
                    "error": {
                        "properties": {"code": {"const": "REPLAY_INCOMPLETE"}},
                        "required": ["code"],
                    }
                },
                "required": ["error"],
            },
            "then": {
                "properties": {
                    "error": {"properties": {"message": {"const": "Exact replay is incomplete."}}}
                }
            },
        },
        {
            "if": {
                "properties": {
                    "error": {
                        "properties": {"code": {"not": {"const": "REPLAY_INCOMPLETE"}}},
                        "required": ["code"],
                    }
                },
                "required": ["error"],
            },
            "then": {
                "properties": {
                    "error": {
                        "properties": {
                            "message": {"const": "The operation could not be completed."}
                        }
                    }
                }
            },
        },
    ]


def _user_input_rules() -> list[dict[str, object]]:
    return [
        {
            "oneOf": [
                {
                    "required": ["text"],
                    "properties": {
                        "text": {"type": "string", "minLength": 1},
                        "attachmentId": {"type": "null"},
                    },
                },
                {
                    "required": ["attachmentId"],
                    "properties": {
                        "text": {"type": "null"},
                        "attachmentId": {"type": "string", "format": "uuid"},
                    },
                },
            ]
        }
    ]


def _memory_rules() -> list[dict[str, object]]:
    return [
        {
            "anyOf": [
                {"properties": {"sourceExperienceEventIds": {"minItems": 1}}},
                {"properties": {"sourceInformationEventIds": {"minItems": 1}}},
            ]
        }
    ]


def _restore_rules() -> list[dict[str, object]]:
    return [
        _when(
            {"mode": {"const": "LATEST"}},
            {
                "properties": {
                    "checkpointDigest": {"type": "null"},
                    "branchId": {"type": "null"},
                }
            },
        ),
        _when(
            {"mode": {"const": "CHECKPOINT"}},
            {
                "properties": {
                    "checkpointDigest": {"type": "string"},
                    "branchId": {"type": "null"},
                },
                "required": ["checkpointDigest"],
            },
        ),
        _when(
            {"mode": {"const": "BRANCH"}},
            {
                "properties": {
                    "checkpointDigest": {"type": "null"},
                    "branchId": {"type": "string"},
                },
                "required": ["branchId"],
            },
        ),
        _when(
            {"mode": {"const": "CHAT"}},
            {"properties": {"branchId": {"type": "null"}}},
        ),
    ]


def _private_grant_rules() -> list[dict[str, object]]:
    return [
        {
            "properties": {
                "privacyClass": {"const": "PRIVATE_SOURCE"},
                "trustSource": {"const": "USER"},
            }
        }
    ]


def _population_band_rules(base: str, allowance: str) -> list[dict[str, object]]:
    return [
        _when(
            {base: {"minimum": 1, "maximum": 50}},
            {"properties": {allowance: {"const": 5}}},
        ),
        _when(
            {base: {"minimum": 51, "maximum": 100}},
            {"properties": {allowance: {"const": 10}}},
        ),
        _when(
            {base: {"minimum": 101}},
            {"properties": {allowance: {"const": 20}}},
        ),
    ]


def _population_rules() -> list[dict[str, object]]:
    return _population_band_rules("basePopulation", "birthAllowance")


def _population_change_rules() -> list[dict[str, object]]:
    return _population_band_rules("newBasePopulation", "newBirthAllowance")


def _llm_slot_rules() -> list[dict[str, object]]:
    https = r"^https://[^\s/@?#]+(?::[0-9]+)?(?:/[^\s?#]*)?$"
    octet = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    loopback = (
        rf"^http://(?:127(?:\.{octet}){{3}}|\[::1\])"
        r"(?::[0-9]+)?(?:/[^\s?#]*)?$"
    )
    forbidden = [{"pattern": "%"}]
    credential_patterns = [
        {"pattern": pattern} for pattern in _credential_text_patterns(provider=True)
    ]
    forbidden.extend(credential_patterns)
    return [
        {
            "properties": {
                "baseUrl": {
                    "anyOf": [{"pattern": https}, {"pattern": loopback}],
                    "not": {"anyOf": forbidden},
                },
                "model": {"not": {"anyOf": credential_patterns}},
            }
        }
    ]


def _web_source_rules() -> list[dict[str, object]]:
    return [
        {"properties": {"url": {"pattern": r"^https://[^\s/@?#]+(?::[0-9]+)?(?:[/?#][^\s]*)?$"}}}
    ]


def _world_event_rules() -> list[dict[str, object]]:
    return [
        {
            "anyOf": [
                {
                    "properties": {
                        "seedStreamId": {"type": "null"},
                        "randomDrawIndex": {"type": "null"},
                    }
                },
                {
                    "properties": {
                        "seedStreamId": {"type": "string"},
                        "randomDrawIndex": {"type": "string"},
                    },
                    "required": ["seedStreamId", "randomDrawIndex"],
                },
            ]
        }
    ]


_RULES = {
    "ApiErrorResponse": _api_error_rules,
    "Claim": _claim_rules,
    "ExportManifest": _export_rules,
    "LlmCallRecord": _llm_rules,
    "LlmSlotConfig": _llm_slot_rules,
    "MemoryRecord": _memory_rules,
    "PersonState": _person_rules,
    "PopulationBaseChanged": _population_change_rules,
    "PopulationConfig": _population_rules,
    "PrivateDataGrant": _private_grant_rules,
    "ReplayManifest": _replay_rules,
    "RestoreCommand": _restore_rules,
    "ToolResult": _tool_result_rules,
    "UserInputEvidence": _user_input_rules,
    "WebSourceEvidence": _web_source_rules,
    "WorldEvent": _world_event_rules,
}


def semantic_constraints(model_name: str) -> list[dict[str, object]]:
    rule_builder = _RULES.get(model_name)
    return [] if rule_builder is None else rule_builder()
