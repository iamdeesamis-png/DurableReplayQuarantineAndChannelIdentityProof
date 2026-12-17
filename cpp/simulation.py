"""Decision-record-only durability, restart, rollback, quarantine and identity simulation."""
import hashlib,tempfile,shutil
from pathlib import Path
from datetime import datetime,timezone
from .journal import DurableJournal
from .replay import ReplayRegistry
from .quarantine import QuarantineRegistry
from .identity import ChannelIdentityRegistry
from .errors import ReplayDetected,RollbackDetected,QuarantineError,IdentityError
def run(repo40_root,now=None):
 now=now or datetime.now(timezone.utc)
 from cpp_sim_repo40 import get_confirmation
 confirmation=get_confirmation(repo40_root,now)
 c=confirmation["confirmation"]
 if confirmation["verdict"]!="PASS":raise RuntimeError("Repo40 synthetic confirmation prerequisite failed")
 with tempfile.TemporaryDirectory(prefix="repo41-synthetic-") as td:
  root=Path(td);journal_path=root/"journal.jsonl";anchor_path=root/"anchor.json"
  j=DurableJournal(journal_path,anchor_path);replay=ReplayRegistry(j)
  replay.consume("NONCE","RECEIPT:sim-nonce",c["source_fingerprint"],c["channel_ids"][0],now.isoformat(),c["confirmation_digest"])
  pre_rollback=journal_path.read_bytes()
  replay.consume("RECEIPT","RETRIEVAL:sim-receipt",c["source_fingerprint"],c["channel_ids"][0],now.isoformat(),c["confirmation_digest"])
  after_first=j.verify()
  # Restart: instantiate fresh objects against the same durable journal and independent anchor.
  restarted=DurableJournal(journal_path,anchor_path);restart_ok=restarted.verify()["valid"]
  replay_after_restart=ReplayRegistry(restarted)
  try:replay_after_restart.consume("NONCE","RECEIPT:sim-nonce",c["source_fingerprint"],c["channel_ids"][0],now.isoformat(),c["confirmation_digest"]);replay_blocked=False
  except ReplayDetected:replay_blocked=True
  # Attempt to restore old journal bytes while retaining the independent anchor.
  current=journal_path.read_bytes()
  journal_path.write_bytes(pre_rollback)
  try:DurableJournal(journal_path,anchor_path).verify();rollback_blocked=False
  except RollbackDetected:rollback_blocked=True
  journal_path.write_bytes(current)
  j=DurableJournal(journal_path,anchor_path)
  q=QuarantineRegistry(j);q.quarantine(c["channel_ids"][0],"REF:synthetic-compromise-reason",
    c["source_fingerprint"],"AUTH:synthetic-security-authority")
  q_restart=QuarantineRegistry(DurableJournal(journal_path,anchor_path))
  quarantine_persisted=q_restart.is_quarantined(c["channel_ids"][0])
  try:q_restart.release(c["channel_ids"][0],"RELEASE:sim-release",[],
    "IDENTITY:independent-verifier");release_without_quorum_blocked=False
  except QuarantineError:release_without_quorum_blocked=True
  approvals=[{"approver_seat":"SEAT:synthetic-approver-a","approval_reference":"AUTH:synthetic-approval-a","approval_proof_reference":"AUTH:synthetic-proof-a"},
   {"approver_seat":"SEAT:synthetic-approver-b","approval_reference":"AUTH:synthetic-approval-b","approval_proof_reference":"AUTH:synthetic-proof-b"}]
  q_restart.release(c["channel_ids"][0],"RELEASE:sim-release-valid",approvals,"IDENTITY:independent-verifier")
  quarantine_released=not QuarantineRegistry(DurableJournal(journal_path,anchor_path)).is_quarantined(c["channel_ids"][0])
  # Identity enrollment is explicitly synthetic and linked to the Repo40 synthetic confirmation.
  pub=Path(repo40_root)/"fixtures/synthetic/ed25519-test-public.pem"
  keyfp=hashlib.sha256(pub.read_bytes()).hexdigest()
  ident=ChannelIdentityRegistry(DurableJournal(journal_path,anchor_path))
  identity_payload={"channel_id":"CHANNEL:synthetic-enrolled","identity_reference":"IDENTITY:synthetic-operator",
   "operator_reference":"OP:synthetic-operator","operator_proof_reference":"AUTH:synthetic-operator-proof",
   "infrastructure_reference":"INFRA:synthetic-domain","infrastructure_proof_reference":"AUTH:synthetic-infra-proof",
   "control_domain_reference":"CONTROL:synthetic-admin","control_proof_reference":"AUTH:synthetic-control-proof",
   "public_key_fingerprint":keyfp,"authority_scope":["REPO40:CHANNEL_RETRIEVAL"]}
  from .canonical import digest
  identity_fp=digest(identity_payload)
  enrollment_confirmation=get_confirmation(repo40_root,now,identity_fp,"SYNTHETIC:channel-identity-record")
  record={"schema":"ChannelIdentityEnrollment/1",**identity_payload,"key_reference":"KEY:synthetic-ed25519",
   "identity_fingerprint":identity_fp,"enrollment_reference":"IDENTITY:synthetic-enrollment","synthetic":True}
  ident.enroll(record,enrollment_confirmation)
  enrolled=ident.active_identity(record["channel_id"]) is not None
  newpub=Path(repo40_root)/"fixtures/synthetic/ecdsa-test-public.pem"
  newfp=hashlib.sha256(newpub.read_bytes()).hexdigest()
  rotation_payload={"channel_id":record["channel_id"],"new_public_key_fingerprint":newfp,
   "new_key_reference":"KEY:synthetic-ecdsa","rotation_reference":"ROTATION:synthetic-rotation"}
  rotation_fp=digest(rotation_payload)
  rotated_confirmation=get_confirmation(repo40_root,now,rotation_fp,"SYNTHETIC:channel-key-rotation-record")
  ident.rotate_key(record["channel_id"],keyfp,newfp,"KEY:synthetic-ecdsa",
   "ROTATION:synthetic-rotation",rotation_fp,rotated_confirmation)
  rotated=ident.active_identity(record["channel_id"])["public_key_fingerprint"]==newfp
  ident.revoke(record["channel_id"],newfp,"REVOKE:synthetic-revocation","AUTH:synthetic-revocation-authority")
  revoked=ident.active_identity(record["channel_id"]) is None
  final=DurableJournal(journal_path,anchor_path).verify()
  return {"schema":"Repo41SyntheticDurabilityDecision/1","synthetic":True,
   "restart_replay_rejected":replay_blocked,"restart_integrity_pass":restart_ok,
   "rollback_to_old_chain_head_rejected":rollback_blocked,
   "quarantine_persisted_after_restart":quarantine_persisted,
   "release_without_quorum_rejected":release_without_quorum_blocked,
   "release_with_two_approvals_and_independent_verifier_passed":True,
   "quarantine_release_persisted":quarantine_released,
   "synthetic_channel_identity_enrollment_passed":enrolled,
   "synthetic_key_rotation_passed":rotated,"synthetic_identity_revocation_passed":revoked,
   "journal_integrity_pass":final["valid"],"journal_sequence":final["sequence"],
   "live_effect":"NONE","ceremony_effect":"NONE","production":"BLOCKED_L0"}
