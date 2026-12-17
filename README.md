# DurableReplayQuarantineAndChannelIdentityProof — Repo41

## Purpose
Repo41 adds durable replay tracking, persistent quarantine decisions, and versioned channel identity/key lifecycle records around Repo40's signed cross-channel confirmation. It integrates with Repo39 intake without modifying Repo40, Repo39 or Repo38.

All local executions are offline, synthetic and execution-disabled. No real channel, identity, operator, trust anchor, key or source is enrolled.

## Live decision
- Channels enrolled: 0.
- Live replay records: 0.
- Live quarantine registry: empty (0 entries).
- Ceremony: NO_GO unchanged.
- Production: BLOCKED_L0.

Synthetic decision records are separate from the live evaluation.

## Durable event journal
cpp/journal.py stores append-only canonical JSON events with monotonic one-based sequence numbers, previous-event SHA-256 digest, current event SHA-256 digest, exclusive process lock around read/append/check, append/flush/fsync of journal bytes, atomic replacement and directory fsync for the local anchor record, and chain validation on every read, restart and append.

The local anchor stores the expected sequence and chain head separately from the journal. A journal restored to an older head is rejected when the separate anchor remains intact. A journal ahead of its anchor is also rejected; the narrow crash window between journal fsync and anchor replacement fails closed and requires supervised recovery.

**Important limit:** two files on one host are not a true rollback-resistant trust boundary. An attacker able to restore both journal and local anchor can roll both back. LocalAnchor is a test adapter only. Production needs an independently controlled, append-only remote/WORM anchor or governance-board/LIVE_LOG receipt that survives host rollback. Repo41 can emit a checkpoint proposal, but it does not submit it or claim the external anchor has accepted it.

Run python3 -m cpp checkpoint-proposal to produce a proposal from the configured live store. An external anchor receipt must independently retain sequence, journal head and journal digest. Do not treat a local file copy as that receipt.

## Replay prevention
ReplayRegistry consumes opaque nonce and receipt references into the append-only journal under an exclusive lock. Duplicate keys are rejected across process restarts. Records bind replay kind and opaque nonce/receipt reference, source fingerprint, channel ID, issued-at timestamp, and Repo40 confirmation digest.

Repo40 remains responsible for authenticating source/channel signatures and receipt freshness. Repo41 persists replay decisions and checks quarantine/identity before an accepted confirmation can enter Repo39. Live use remains blocked until an external rollback-resistant anchor is available.

## Quarantine
Quarantine and release are append-only journal events. Quarantine binds channel ID, opaque reason reference, evidence fingerprint and authority reference. Quarantine remains active after process restart.

A release request requires two distinct approver seats, approval references, proof references, and a separate independent verifier reference. The verifier cannot also be one of the approver seats. Release is itself recorded as a new event; earlier quarantine evidence is never erased.

Current code checks the structure and independence of opaque references; it does not cryptographically authenticate real approvers or verifier. In-person verification and independent validation of proof references remain mandatory. Synthetic release PASS is a protocol test only.

## Channel identity enrollment
A ChannelIdentityEnrollment/1 record binds channel ID and opaque identity reference, operator identity reference and proof reference, infrastructure reference and proof reference, control/administrative-domain reference and proof reference, public-key SHA-256 fingerprint and opaque key reference, authority scope, identity-record fingerprint and enrollment reference.

Enrollment requires a Repo40 cross-channel confirmation of the exact identity-record fingerprint from at least two channels. Identity records are append-only. Key rotation requires a separate Repo40 confirmation over a rotation evidence record; revocation is an append-only event. Identity references are not personal names or identity documents.

These opaque proof references are placeholders for real in-person evidence. They are not verified identities or proof of independence. No real identity enrollment was performed.

## Repo40 and Repo39 integration
accept_repo40_confirmation(...) requires a successful Repo40 cross-channel confirmation, checks the source fingerprint and that the channel is in the confirmed channel set, rejects quarantined channels, requires an enrolled non-revoked channel identity, and consumes nonce and receipt references in the durable journal.

The Repo39 integration test loads the actual Repo39 workflow and its Repo38-derived fixture, obtains a Repo40 synthetic cross-channel confirmation bound to the Repo39 source fingerprint/reference, checks Repo41 channel identity/replay/quarantine gates, and invokes Repo40's Repo39 authenticity binder. The test asserts Repo39 reaches AUTHENTICITY_CHECKED and its audit chain remains valid. All fixture data and cryptographic material are synthetic.

## Synthetic simulation
python3 -m cpp simulate uses Repo40's actual synthetic Ed25519 source and two signed channel receipt flow. It demonstrates replay rejected after a fresh process object is created, old journal head rejected while the separate anchor remains current, quarantine persists after restart, release without two approvers is rejected, two-seat release plus a separate verifier reference is accepted in the synthetic protocol, synthetic channel identity enrollment/key rotation/revocation append correctly, and final journal/anchor verify.

Expected result: every synthetic check PASS, live_effect=NONE, ceremony_effect=NONE, production BLOCKED_L0.

The simulation does not create real identity or quarantine evidence and does not alter the live state.

## Exact in-person channel enrollment steps — not performed
1. Source/channel owner presents the channel's legal authority and approved purpose to an authorized independent reviewer in person.
2. Verify the operator's authority using the approved independent identity process. Retain only opaque proof references and public fingerprints; do not copy identity documents into Repo41.
3. Verify the infrastructure provider/domain and its administrative control boundary independently. Obtain a distinct proof reference from a separately controlled reviewer.
4. Verify the channel's control/administrative domain is distinct from other channels. Shared operator, infrastructure or control authority means the channels are not independent.
5. In person, inspect the channel public key and calculate its SHA-256 fingerprint. Confirm the same fingerprint and identity record through two independent Repo40-approved channels. Never request or export private keys.
6. Confirm the identity-record fingerprint binds the operator, infrastructure, control domain, key fingerprint, scope and channel reference as one canonical evidence record.
7. Record the source/channel authority scope, expiration, revocation contact and rotation policy. Obtain independent reviewer sign-off.
8. Create the enrollment receipt only after independent verification. Require an external rollback-resistant board/WORM anchor for the journal sequence and head.
9. For rotation, independently verify the new-key rotation evidence through two channels, append a rotation event, and retain the previous key lineage. For revocation, independently validate the revocation authority and append a revocation event.
10. For quarantine release, two distinct authorized approvers must provide independently verifiable approvals, followed by a third independent verifier. Preserve all prior quarantine events and anchor the new journal head externally.
11. Keep ceremony NO-GO and production BLOCKED_L0 until the authorized governance decision-maker separately approves live enrollment and all upstream gates pass.

## CLI
- python3 -m cpp live-evaluate
- python3 -m cpp verify-live-store
- python3 -m cpp checkpoint-proposal
- python3 -m cpp simulate
- python3 -m unittest discover -s tests -v
- ./ci.sh

Python standard library only. fcntl uses the Linux/POSIX file-lock interface. No package installation or network access.

## Limitations and production gates
- The local anchor is a test adapter, not a remote trust anchor.
- If both local journal and local anchor are rolled back together, the local implementation cannot detect it.
- External board/WORM anchor integration is NOT IMPLEMENTED; no real anchor receipt exists.
- Crash between journal fsync and anchor replacement fails closed; supervised recovery procedure is not implemented.
- No hardware monotonic counter, TPM/HSM, secure boot measurement, remote witness or independent WORM retention is implemented.
- Quarantine approver/verifier proof references are structurally checked but not cryptographically authenticated as real people.
- Operator, infrastructure and control-domain identity references are synthetic placeholders, not independently authenticated real identities.
- No live source/channel registry, replay data or quarantine records exist.
- No production execution, deployment, ceremony, release or publication is authorized.

Run python3 run_disposable.py for temporary synthetic test keys. Historical evidence predates sanitization.
