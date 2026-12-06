from datetime import datetime

from pydantic import Field, TypeAdapter, model_validator

from contracts.models.base import (
    JSON_SAFE_INT_MAX,
    ContentRecord,
    OpaqueId,
    PrivacyClass,
    TrustSource,
    UtcDateTime,
)

_utc_adapter = TypeAdapter(UtcDateTime)


class PrivateDataGrant(ContentRecord):
    grant_id: OpaqueId
    run_id: OpaqueId
    source_attachment_id: OpaqueId
    granted_at: UtcDateTime
    allow_derived_content: bool
    revoked_at: UtcDateTime | None = None
    settings_version: int = Field(ge=1, le=JSON_SAFE_INT_MAX)

    @model_validator(mode="after")
    def user_grant_for_private_attachment(self):
        if (
            self.privacy_class != PrivacyClass.PRIVATE_SOURCE
            or self.trust_source != TrustSource.USER
        ):
            raise ValueError("Private grants must be user-issued for PRIVATE_SOURCE material")
        if self.revoked_at is not None and self.revoked_at < self.granted_at:
            raise ValueError("revokedAt cannot precede grantedAt")
        return self


def assert_grant_allows(
    grant: PrivateDataGrant,
    *,
    run_id: str,
    source_attachment_id: str,
    derived_content: bool,
    at_time: datetime | str,
) -> None:
    observed_at = _utc_adapter.validate_python(at_time)
    if grant.run_id != run_id:
        raise ValueError("Grant belongs to a different run")
    if grant.source_attachment_id != source_attachment_id:
        raise ValueError("Grant belongs to a different attachment")
    if grant.revoked_at is not None and observed_at >= grant.revoked_at:
        raise ValueError("Grant has been revoked")
    if observed_at < grant.granted_at:
        raise ValueError("Grant is not active yet")
    if derived_content and not grant.allow_derived_content:
        raise ValueError("Derived content is not permitted by this grant")
