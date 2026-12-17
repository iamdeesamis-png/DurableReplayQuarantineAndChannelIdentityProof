"""Opaque channel identity bindings; synthetic proof only, no real identity claims."""
from .canonical import fp,ref,digest
from .errors import IdentityError
class ChannelIdentityRegistry:
 def __init__(self,journal):self.journal=journal
 def enroll(self,record,repo40_confirmation):
  if not isinstance(record,dict) or record.get("schema")!="ChannelIdentityEnrollment/1":
   raise IdentityError("IDENTITY_ENROLLMENT_SCHEMA_INVALID")
  required=("channel_id","identity_reference","operator_reference","operator_proof_reference",
   "infrastructure_reference","infrastructure_proof_reference","control_domain_reference",
   "control_proof_reference","public_key_fingerprint","key_reference","authority_scope",
   "identity_fingerprint","enrollment_reference","synthetic")
  if any(k not in record for k in required):raise IdentityError("IDENTITY_ENROLLMENT_FIELDS_MISSING")
  for k in ("channel_id","identity_reference","operator_reference","operator_proof_reference",
   "infrastructure_reference","infrastructure_proof_reference","control_domain_reference",
   "control_proof_reference","key_reference","enrollment_reference"):
   if not ref(record[k]):raise IdentityError("IDENTITY_REFERENCE_INVALID:"+k)
  for k in ("public_key_fingerprint","identity_fingerprint"):
   if not fp(record[k]):raise IdentityError("IDENTITY_FINGERPRINT_INVALID:"+k)
  if not isinstance(record["authority_scope"],list) or not record["authority_scope"]:raise IdentityError("IDENTITY_SCOPE_EMPTY")
  c=repo40_confirmation.get("confirmation",repo40_confirmation)
  if repo40_confirmation.get("valid") is False or c.get("status") not in {"PASS_SYNTHETIC_CROSS_CHANNEL","PASS_CROSS_CHANNEL"}:
   raise IdentityError("REPO40_CROSS_CHANNEL_CONFIRMATION_REQUIRED")
  if len(set(c.get("channel_ids",[])))<2:raise IdentityError("IDENTITY_TWO_CHANNEL_CONFIRMATION_REQUIRED")
  if record["identity_fingerprint"]!=c.get("source_fingerprint"):
   raise IdentityError("IDENTITY_FINGERPRINT_NOT_CROSS_CHANNEL_CONFIRMED")
  if self.journal.seen("CHANNEL_ENROLLED",record["channel_id"]):raise IdentityError("CHANNEL_ALREADY_ENROLLED")
  event={"kind":"CHANNEL_ENROLLED","channel_id":record["channel_id"],
   "identity_reference":record["identity_reference"],"identity_fingerprint":record["identity_fingerprint"],
   "operator_reference":record["operator_reference"],"operator_proof_reference":record["operator_proof_reference"],
   "infrastructure_reference":record["infrastructure_reference"],"infrastructure_proof_reference":record["infrastructure_proof_reference"],
   "control_domain_reference":record["control_domain_reference"],"control_proof_reference":record["control_proof_reference"],
   "public_key_fingerprint":record["public_key_fingerprint"],"key_reference":record["key_reference"],
   "authority_scope":record["authority_scope"],"enrollment_reference":record["enrollment_reference"],
   "confirmation_digest":c.get("confirmation_digest"),"synthetic":record.get("synthetic") is True}
  return self.journal.append(event)
 def rotate_key(self,channel_id,old_fingerprint,new_fingerprint,new_key_reference,rotation_reference,rotation_evidence_fingerprint,repo40_confirmation):
  if not all(ref(x) for x in (channel_id,new_key_reference,rotation_reference)) or not all(fp(x) for x in (old_fingerprint,new_fingerprint,rotation_evidence_fingerprint)):
   raise IdentityError("KEY_ROTATION_FIELDS_INVALID")
  if old_fingerprint==new_fingerprint:raise IdentityError("KEY_ROTATION_FINGERPRINT_UNCHANGED")
  c=repo40_confirmation.get("confirmation",repo40_confirmation)
  if repo40_confirmation.get("valid") is False or c.get("status") not in {"PASS_SYNTHETIC_CROSS_CHANNEL","PASS_CROSS_CHANNEL"}:
   raise IdentityError("KEY_ROTATION_CROSS_CHANNEL_CONFIRMATION_REQUIRED")
  if c.get("source_fingerprint")!=rotation_evidence_fingerprint:raise IdentityError("ROTATION_EVIDENCE_NOT_CROSS_CHANNEL_CONFIRMED")
  active=self.active_identity(channel_id)
  if not active or active.get("public_key_fingerprint")!=old_fingerprint:raise IdentityError("OLD_KEY_FINGERPRINT_NOT_CURRENT")
  return self.journal.append({"kind":"KEY_ROTATED","channel_id":channel_id,"old_fingerprint":old_fingerprint,
   "new_fingerprint":new_fingerprint,"new_key_reference":new_key_reference,
   "rotation_reference":rotation_reference,"rotation_evidence_fingerprint":rotation_evidence_fingerprint,"confirmation_digest":c.get("confirmation_digest"),
   "synthetic":c.get("synthetic") is True})
 def revoke(self,channel_id,key_fingerprint,revocation_reference,authority_reference):
  if not all(ref(x) for x in (channel_id,revocation_reference,authority_reference)) or not fp(key_fingerprint):
   raise IdentityError("REVOCATION_FIELDS_INVALID")
  active=self.active_identity(channel_id)
  if not active or active.get("public_key_fingerprint")!=key_fingerprint:raise IdentityError("REVOCATION_KEY_NOT_CURRENT")
  return self.journal.append({"kind":"CHANNEL_IDENTITY_REVOKED","channel_id":channel_id,
   "key_fingerprint":key_fingerprint,"revocation_reference":revocation_reference,
   "authority_reference":authority_reference})
 def active_identity(self,channel_id):
  current=None
  for row in self.journal.snapshot():
   e=row["event"]
   if e.get("channel_id")!=channel_id:continue
   if e["kind"]=="CHANNEL_ENROLLED":current=e
   elif e["kind"]=="KEY_ROTATED" and current:current={**current,"public_key_fingerprint":e["new_fingerprint"],"key_reference":e["new_key_reference"]}
   elif e["kind"]=="CHANNEL_IDENTITY_REVOKED":current=None
  return current
