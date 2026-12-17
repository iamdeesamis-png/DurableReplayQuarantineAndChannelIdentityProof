"""Append-only quarantine decisions; release requires a two-seat independent quorum."""
from .canonical import ref,fp
from .errors import QuarantineError
class QuarantineRegistry:
 def __init__(self,journal):self.journal=journal
 def quarantine(self,channel_id,reason_reference,evidence_fingerprint,authority_reference):
  if not all(ref(x) for x in (channel_id,reason_reference,authority_reference)) or not fp(evidence_fingerprint):
   raise QuarantineError("QUARANTINE_FIELDS_INVALID")
  if self.is_quarantined(channel_id):return {"valid":False,"status":"ALREADY_QUARANTINED"}
  e={"kind":"CHANNEL_QUARANTINED","channel_id":channel_id,"reason_reference":reason_reference,
   "evidence_fingerprint":evidence_fingerprint,"authority_reference":authority_reference}
  return self.journal.append(e)
 def release(self,channel_id,release_reference,approvals,independent_verifier_reference):
  if not ref(channel_id) or not ref(release_reference) or not ref(independent_verifier_reference):
   raise QuarantineError("RELEASE_REFERENCES_INVALID")
  if not isinstance(approvals,list) or len(approvals)<2:raise QuarantineError("RELEASE_QUORUM_LT_TWO")
  seats=[x.get("approver_seat") for x in approvals if isinstance(x,dict)]
  if len(seats)!=len(approvals) or any(not ref(x) for x in seats) or len(set(seats))<2:
   raise QuarantineError("RELEASE_APPROVERS_NOT_INDEPENDENT")
  if not all(ref(x.get("approval_reference")) and ref(x.get("approval_proof_reference")) for x in approvals):
   raise QuarantineError("RELEASE_APPROVAL_PROOF_REFERENCE_INVALID")
  if not ref(independent_verifier_reference):raise QuarantineError("INDEPENDENT_VERIFIER_REFERENCE_INVALID")
  if independent_verifier_reference in seats:raise QuarantineError("VERIFIER_MUST_BE_INDEPENDENT_OF_APPROVERS")
  if not self.is_quarantined(channel_id):raise QuarantineError("CHANNEL_NOT_QUARANTINED")
  return self.journal.append({"kind":"CHANNEL_QUARANTINE_RELEASED","channel_id":channel_id,
   "release_reference":release_reference,"approvals":approvals,
   "independent_verifier_reference":independent_verifier_reference,
   "verification_proof_reference":"AUTH:independent-release-verification-proof"})
 def is_quarantined(self,channel_id):
  state=False
  for row in self.journal.snapshot():
   e=row["event"]
   if e.get("channel_id")==channel_id:
    if e["kind"]=="CHANNEL_QUARANTINED":state=True
    elif e["kind"]=="CHANNEL_QUARANTINE_RELEASED":state=False
  return state
 def assert_usable(self,channel_id):
  if self.is_quarantined(channel_id):raise QuarantineError("CHANNEL_QUARANTINED")
  return True
