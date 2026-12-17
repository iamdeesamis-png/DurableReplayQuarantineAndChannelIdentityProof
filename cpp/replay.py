"""Durable nonce/receipt replay registry backed by the anchored append-only journal."""
from .canonical import ref,fp
from .errors import ReplayDetected
class ReplayRegistry:
 def __init__(self,journal):self.journal=journal
 def consume(self,kind,value,source_fingerprint,channel_id,issued_at,receipt_digest):
  if kind not in {"NONCE","RECEIPT"}:raise ValueError("REPLAY_KIND_NOT_ALLOWLISTED")
  if not ref(value) or not ref(channel_id) or not fp(source_fingerprint) or not fp(receipt_digest):
   raise ValueError("REPLAY_RECORD_FIELDS_INVALID")
  event={"kind":"REPLAY_CONSUMED","replay_kind":kind,"value":value,
   "source_fingerprint":source_fingerprint,"channel_id":channel_id,
   "issued_at":issued_at,"receipt_digest":receipt_digest}
  # Unique key is the replay kind plus opaque value; scan and append under one exclusive journal lock.
  return self.journal.append_once("REPLAY_KEY",kind+":"+value,event | {"kind":"REPLAY_KEY","value":kind+":"+value,
   "record":event})
 def contains(self,kind,value):
  return self.journal.seen("REPLAY_KEY",kind+":"+value)
 def assert_fresh(self,kind,value):
  if self.contains(kind,value):raise ReplayDetected("REPLAY_DETECTED_AFTER_RESTART")
  return True
