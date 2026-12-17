"""Repo40/Repo39 boundary adapter. Upstream projects remain read-only."""
from .canonical import ref,fp
from .errors import IdentityError,QuarantineError
def accept_repo40_confirmation(confirmation,channel_ids,quarantine,identity_registry,replay_registry,
                                nonce,receipt_reference,source_fingerprint,issued_at,channel_id):
 c=confirmation.get("confirmation",confirmation) if isinstance(confirmation,dict) else {}
 if confirmation.get("valid") is False or c.get("status") not in {"PASS_SYNTHETIC_CROSS_CHANNEL","PASS_CROSS_CHANNEL"}:
  raise IdentityError("REPO40_CONFIRMATION_REQUIRED")
 if c.get("source_fingerprint")!=source_fingerprint:raise IdentityError("REPO40_SOURCE_FINGERPRINT_MISMATCH")
 if set(channel_ids)!=set(c.get("channel_ids",[])):raise IdentityError("CHANNEL_SET_DIFFERS_FROM_REPO40_CONFIRMATION")
 if channel_id not in c.get("channel_ids",[]):raise IdentityError("CHANNEL_NOT_IN_REPO40_CONFIRMATION")
 quarantine.assert_usable(channel_id)
 active=identity_registry.active_identity(channel_id)
 if not active:raise IdentityError("CHANNEL_IDENTITY_NOT_ENROLLED")
 if not ref(nonce) or not ref(receipt_reference) or not fp(source_fingerprint):raise IdentityError("RECEIPT_BINDING_INVALID")
 replay_registry.consume("NONCE",nonce,source_fingerprint,channel_id,issued_at,c["confirmation_digest"])
 replay_registry.consume("RECEIPT",receipt_reference,source_fingerprint,channel_id,issued_at,c["confirmation_digest"])
 return {"valid":True,"status":"REPO40_CONFIRMATION_ACCEPTED","confirmation_digest":c["confirmation_digest"],
  "channel_id":channel_id,"identity_fingerprint":active["identity_fingerprint"],"live_effect":"NONE"}
