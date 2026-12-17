import copy,hashlib,importlib,importlib.util,json,sys,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone
from cpp.journal import DurableJournal
from cpp.replay import ReplayRegistry
from cpp.quarantine import QuarantineRegistry
from cpp.identity import ChannelIdentityRegistry
from cpp.errors import ReplayDetected,RollbackDetected,ChainIntegrityError,QuarantineError,IdentityError
from cpp.atomic import read_json,write_json
from cpp.canonical import digest
from cpp.live import evaluate
from cpp_sim_repo40 import get_confirmation
ROOT=Path(__file__).resolve().parents[1]
REPO40=Path.home()/"work/IndependentEvidenceSourceAuthenticationAndCrossChannelProof"
NOW=datetime(2026,12,16,10,0,tzinfo=timezone.utc)
class Repo41Tests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory(prefix="repo41-test-");self.root=Path(self.t.name)
  self.jp=self.root/"events.jsonl";self.ap=self.root/"anchor.json"
  self.j=DurableJournal(self.jp,self.ap);self.replay=ReplayRegistry(self.j)
  self.fp="a"*64;self.channel="CHANNEL:test-channel";self.receipt="RETRIEVAL:test-receipt"
 def tearDown(self):self.t.cleanup()
 def consume(self,value="RECEIPT:test-nonce",kind="NONCE"):
  return self.replay.consume(kind,value,self.fp,self.channel,NOW.isoformat(),"b"*64)
 def test_append_hash_chain_and_monotonic_counter(self):
  a=self.consume();b=self.consume("RECEIPT:other","RECEIPT")
  self.assertEqual(a["sequence"],1);self.assertEqual(b["sequence"],2)
  self.assertTrue(self.j.verify()["valid"])
 def test_replay_rejected_after_restart(self):
  self.consume();fresh=ReplayRegistry(DurableJournal(self.jp,self.ap))
  with self.assertRaises(ReplayDetected):fresh.consume("NONCE","RECEIPT:test-nonce",self.fp,self.channel,NOW.isoformat(),"b"*64)
 def test_old_chain_head_rollback_rejected(self):
  self.consume();old=self.jp.read_bytes();self.consume("RECEIPT:second","RECEIPT")
  current=self.jp.read_bytes();self.jp.write_bytes(old)
  with self.assertRaises(RollbackDetected):DurableJournal(self.jp,self.ap).verify()
  self.jp.write_bytes(current);self.assertTrue(DurableJournal(self.jp,self.ap).verify()["valid"])
 def test_counter_regression_rejected(self):
  self.consume();anchor=read_json(self.ap);anchor["sequence"]=0
  anchor["head"]="0"*64;anchor["anchor_digest"]=digest({"sequence":0,"head":"0"*64})
  write_json(self.ap,anchor)
  with self.assertRaises(RollbackDetected):self.j.verify()
 def test_journal_ahead_anchor_crash_window_fail_closed(self):
  self.consume();anchor=read_json(self.ap);anchor["sequence"]=0;anchor["head"]="0"*64
  anchor["anchor_digest"]=digest({"sequence":0,"head":"0"*64});write_json(self.ap,anchor)
  with self.assertRaises(RollbackDetected):self.j.verify()
 def test_chain_corruption_rejected(self):
  self.consume();data=self.jp.read_text().replace("RECEIPT:test-nonce","RECEIPT:tampered")
  self.jp.write_text(data)
  with self.assertRaises(ChainIntegrityError):self.j.verify()
 def test_quarantine_persists_after_restart(self):
  q=QuarantineRegistry(self.j);q.quarantine(self.channel,"REF:reason",self.fp,"AUTH:authority")
  fresh=QuarantineRegistry(DurableJournal(self.jp,self.ap))
  self.assertTrue(fresh.is_quarantined(self.channel))
  with self.assertRaises(QuarantineError):fresh.assert_usable(self.channel)
 def test_release_without_quorum_rejected(self):
  q=QuarantineRegistry(self.j);q.quarantine(self.channel,"REF:reason",self.fp,"AUTH:authority")
  with self.assertRaises(QuarantineError):q.release(self.channel,"RELEASE:try",[],"IDENTITY:verifier")
 def test_release_same_approver_twice_rejected(self):
  q=QuarantineRegistry(self.j);q.quarantine(self.channel,"REF:reason",self.fp,"AUTH:authority")
  approvals=[{"approver_seat":"SEAT:same","approval_reference":"AUTH:a"},
   {"approver_seat":"SEAT:same","approval_reference":"AUTH:b"}]
  with self.assertRaises(QuarantineError):q.release(self.channel,"RELEASE:try",approvals,"IDENTITY:verifier")
 def test_release_verifier_must_be_independent(self):
  q=QuarantineRegistry(self.j);q.quarantine(self.channel,"REF:reason",self.fp,"AUTH:authority")
  approvals=[{"approver_seat":"SEAT:a","approval_reference":"AUTH:a","approval_proof_reference":"AUTH:proof-a"},
   {"approver_seat":"SEAT:b","approval_reference":"AUTH:b","approval_proof_reference":"AUTH:proof-b"}]
  with self.assertRaises(QuarantineError):q.release(self.channel,"RELEASE:try",approvals,"SEAT:a")
 def test_quarantine_release_persists_after_restart(self):
  q=QuarantineRegistry(self.j);q.quarantine(self.channel,"REF:reason",self.fp,"AUTH:authority")
  approvals=[{"approver_seat":"SEAT:a","approval_reference":"AUTH:a","approval_proof_reference":"AUTH:proof-a"},
   {"approver_seat":"SEAT:b","approval_reference":"AUTH:b","approval_proof_reference":"AUTH:proof-b"}]
  q.release(self.channel,"RELEASE:valid",approvals,"IDENTITY:verifier")
  self.assertFalse(QuarantineRegistry(DurableJournal(self.jp,self.ap)).is_quarantined(self.channel))
 def test_identity_enrollment_requires_repo40_cross_channel_confirmation(self):
  registry=ChannelIdentityRegistry(self.j)
  with self.assertRaises(IdentityError):registry.enroll(self.identity_record("c"*64),{"valid":False})
 def test_identity_substitution_rejected(self):
  confirm=get_confirmation(REPO40,NOW,source_fingerprint=self.fp,source_reference="SYNTHETIC:identity-record")
  registry=ChannelIdentityRegistry(self.j);record=self.identity_record("c"*64)
  with self.assertRaises(IdentityError):registry.enroll(record,confirm)
 def test_identity_enrollment_two_channel_pass(self):
  identity_fp="c"*64
  confirm=get_confirmation(REPO40,NOW,source_fingerprint=identity_fp,source_reference="SYNTHETIC:identity-record")
  registry=ChannelIdentityRegistry(self.j);record=self.identity_record(identity_fp)
  registry.enroll(record,confirm)
  self.assertIsNotNone(registry.active_identity(record["channel_id"]))
 def test_key_rotation_requires_cross_channel_evidence(self):
  identity_fp="c"*64;confirm=get_confirmation(REPO40,NOW,source_fingerprint=identity_fp,source_reference="SYNTHETIC:identity-record")
  registry=ChannelIdentityRegistry(self.j);record=self.identity_record(identity_fp);registry.enroll(record,confirm)
  with self.assertRaises(IdentityError):
   registry.rotate_key(record["channel_id"],record["public_key_fingerprint"],"d"*64,
    "KEY:new","ROTATION:new","e"*64,{"valid":False})
 def test_key_rotation_and_revocation_append_events(self):
  identity_fp="c"*64;confirm=get_confirmation(REPO40,NOW,source_fingerprint=identity_fp,source_reference="SYNTHETIC:identity-record")
  registry=ChannelIdentityRegistry(self.j);record=self.identity_record(identity_fp);registry.enroll(record,confirm)
  newfp="d"*64;rotation_fp="e"*64
  rot=get_confirmation(REPO40,NOW,source_fingerprint=rotation_fp,source_reference="SYNTHETIC:rotation-record")
  registry.rotate_key(record["channel_id"],record["public_key_fingerprint"],newfp,"KEY:new",
   "ROTATION:new",rotation_fp,rot)
  self.assertEqual(registry.active_identity(record["channel_id"])["public_key_fingerprint"],newfp)
  registry.revoke(record["channel_id"],newfp,"REVOKE:test","AUTH:revocation-authority")
  self.assertIsNone(registry.active_identity(record["channel_id"]))
 def test_repo40_repo41_repo39_intake_integration(self):
  repo39=Path.home()/"work/CeremonyEvidenceAcquisitionAndIndependentVerificationProof/cpp"
  spec=importlib.util.spec_from_file_location("repo41_repo39",repo39/"__init__.py",submodule_search_locations=[str(repo39)])
  pkg=importlib.util.module_from_spec(spec);sys.modules["repo41_repo39"]=pkg;spec.loader.exec_module(pkg)
  from repo41_repo39.workflow import Workflow
  from repo41_repo39.ledger import enrich
  from repo41_repo39.fixtures import submission
  ledger=Path.home()/"work/IndependentCeremonyReadinessAndEvidenceReconciliationProof/examples/repo34-missing-item-ledger.json"
  rows=enrich(json.loads(ledger.read_text())["items"]);row=rows[0];w=Workflow(rows,now=NOW)
  sub=submission(row,NOW);self.assertTrue(w.submit(row["item_id"],sub)["valid"])
  source_fp=sub["provenance"]["source_fingerprint"];source_ref=sub["provenance"]["source_reference"]
  evidence_confirmation=get_confirmation(REPO40,NOW,source_fp,source_ref)
  identity_fp="c"*64
  identity_confirmation=get_confirmation(REPO40,NOW,identity_fp,"SYNTHETIC:channel-identity")
  channel_id=evidence_confirmation["confirmation"]["channel_ids"][0]
  record=self.identity_record(identity_fp);record["channel_id"]=channel_id
  identities=ChannelIdentityRegistry(self.j);identities.enroll(record,identity_confirmation)
  quarantine=QuarantineRegistry(self.j);replay=ReplayRegistry(self.j)
  accepted=__import__("cpp.integration",fromlist=["accept_repo40_confirmation"]).accept_repo40_confirmation(
   evidence_confirmation,evidence_confirmation["confirmation"]["channel_ids"],quarantine,identities,replay,
   "RECEIPT:repo39-nonce","RETRIEVAL:repo39-receipt",source_fp,NOW.isoformat(),channel_id)
  self.assertTrue(accepted["valid"])
  repo40=REPO40/"cpp"
  spec40=importlib.util.spec_from_file_location("repo41_repo40",repo40/"__init__.py",submodule_search_locations=[str(repo40)])
  pkg40=importlib.util.module_from_spec(spec40);sys.modules["repo41_repo40"]=pkg40;spec40.loader.exec_module(pkg40)
  from repo41_repo40.protocol import bind_repo39_authenticity
  bound=bind_repo39_authenticity(w,row["item_id"],"REPO41_AUTH_CHECKER",evidence_confirmation,source_ref)
  self.assertTrue(bound["valid"]);self.assertEqual(bound["repo39_state"],"AUTHENTICITY_CHECKED")
  self.assertTrue(w.verify_audit()["valid"])
  self.assertTrue(self.j.verify()["valid"])
 def test_anchor_digest_tampering_rejected(self):
  self.consume();anchor=read_json(self.ap);anchor["head"]="f"*64;write_json(self.ap,anchor)
  with self.assertRaises(RollbackDetected):self.j.verify()
 def test_repo40_receipt_blocked_when_channel_quarantined_after_restart(self):
  confirmation=get_confirmation(REPO40,NOW,source_fingerprint=self.fp,source_reference="SYNTHETIC:evidence")
  c=confirmation["confirmation"];channel=c["channel_ids"][0]
  identity_fp="c"*64;identity_confirmation=get_confirmation(REPO40,NOW,identity_fp,"SYNTHETIC:identity")
  record=self.identity_record(identity_fp);record["channel_id"]=channel
  identities=ChannelIdentityRegistry(self.j);identities.enroll(record,identity_confirmation)
  quarantine=QuarantineRegistry(self.j);quarantine.quarantine(channel,"REF:compromise",self.fp,"AUTH:authority")
  fresh=DurableJournal(self.jp,self.ap)
  from cpp.integration import accept_repo40_confirmation
  with self.assertRaises(QuarantineError):
   accept_repo40_confirmation(confirmation,c["channel_ids"],QuarantineRegistry(fresh),
    ChannelIdentityRegistry(fresh),ReplayRegistry(fresh),"RECEIPT:blocked","RETRIEVAL:blocked",
    self.fp,NOW.isoformat(),channel)
 def test_repo40_channel_set_substitution_rejected(self):
  confirmation=get_confirmation(REPO40,NOW,source_fingerprint=self.fp,source_reference="SYNTHETIC:evidence")
  c=confirmation["confirmation"];channel=c["channel_ids"][0]
  identity_fp="c"*64;identity_confirmation=get_confirmation(REPO40,NOW,identity_fp,"SYNTHETIC:identity")
  record=self.identity_record(identity_fp);record["channel_id"]=channel
  identities=ChannelIdentityRegistry(self.j);identities.enroll(record,identity_confirmation)
  from cpp.integration import accept_repo40_confirmation
  with self.assertRaises(IdentityError):
   accept_repo40_confirmation(confirmation,["CHANNEL:substituted"],QuarantineRegistry(self.j),
    identities,ReplayRegistry(self.j),"RECEIPT:sub","RETRIEVAL:sub",self.fp,NOW.isoformat(),channel)
 def test_fuzz_malformed_anchor_records_fail_closed(self):
  for bad in (None,{},{"sequence":-1,"head":"x","anchor_digest":"x"}):
   write_json(self.ap,bad)
   with self.assertRaises(RollbackDetected):self.j.verify()
  self.ap.unlink(missing_ok=True)
 def test_fuzz_malformed_quorum_fail_closed(self):
  q=QuarantineRegistry(self.j);q.quarantine(self.channel,"REF:reason",self.fp,"AUTH:authority")
  for approvals in (None,{},[None],[{}],[{"approver_seat":"bad"}]):
   with self.assertRaises(QuarantineError):q.release(self.channel,"RELEASE:try",approvals,"IDENTITY:verifier")
 def test_live_evaluation_exact(self):
  x=evaluate();self.assertEqual(x["channels_enrolled"],0);self.assertEqual(x["live_replay_records"],0)
  self.assertEqual(x["live_quarantine_registry"],{"entries":0,"state":"EMPTY"})
  self.assertEqual(x["ceremony"],"NO_GO_UNCHANGED");self.assertEqual(x["production"],"BLOCKED_L0")
 def test_synthetic_durability_simulation(self):
  from cpp.simulation import run
  x=run(REPO40,NOW)
  for k in ("restart_replay_rejected","restart_integrity_pass","rollback_to_old_chain_head_rejected",
   "quarantine_persisted_after_restart","release_without_quorum_rejected",
   "release_with_two_approvals_and_independent_verifier_passed","quarantine_release_persisted",
   "synthetic_channel_identity_enrollment_passed","synthetic_key_rotation_passed",
   "synthetic_identity_revocation_passed","journal_integrity_pass"):self.assertTrue(x[k],k)
  self.assertEqual(x["live_effect"],"NONE");self.assertEqual(x["production"],"BLOCKED_L0")
 def identity_record(self,identity_fp):
  pub=REPO40/"fixtures/synthetic/ed25519-test-public.pem"
  return {"schema":"ChannelIdentityEnrollment/1","channel_id":self.channel,
   "identity_reference":"IDENTITY:synthetic-test","operator_reference":"OP:synthetic-test",
   "operator_proof_reference":"AUTH:operator-proof","infrastructure_reference":"INFRA:synthetic-test",
   "infrastructure_proof_reference":"AUTH:infra-proof","control_domain_reference":"CONTROL:synthetic-test",
   "control_proof_reference":"AUTH:control-proof","public_key_fingerprint":hashlib.sha256(pub.read_bytes()).hexdigest(),
   "key_reference":"KEY:synthetic-test","authority_scope":["REPO40:CHANNEL_RETRIEVAL"],
   "identity_fingerprint":identity_fp,"enrollment_reference":"IDENTITY:enrollment","synthetic":True}
if __name__=="__main__":unittest.main(verbosity=2)
