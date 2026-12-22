package rfchain

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The phase fixture tests consensus transitions, not financial execution. It
// uses the registered test identities and deterministic entries, with a small
// idempotent ledger callback so that an execution count is independently visible.
type pbftPhaseLedger struct {
	height   uint64
	previous string
	executed int
	saved    PBFTPersistent
	fail     func(PBFTPersistent) bool
}

func pbftPhaseFixture(t *testing.T) (*harness, *PBFTEngine, *pbftPhaseLedger) {
	t.Helper()
	h := fixture(t)
	h.cfg.Consensus = "pbft-v3"
	ledger := &pbftPhaseLedger{previous: Hash("phase-fixture-genesis")}
	member := h.cfg.Committees["MS0"].Members[2].ID
	e := &PBFTEngine{
		cfg: h.cfg, domain: "MS0", member: member, key: h.members["MS0"][member],
		persistent:    PBFTPersistent{Version: 3, Network: h.cfg.Network, Domain: "MS0", Member: member, Height: 1, Previous: ledger.previous},
		futureChanges: map[uint64]map[string]PBFTViewChange{}, results: map[string]PBFTResult{},
		stop: make(chan struct{}), done: make(chan struct{}), notify: make(chan struct{}, 1),
	}
	e.hooks = PBFTCallbacks{
		Head: func() (uint64, string) { return ledger.height, ledger.previous },
		Evaluate: func(p Proposal) (Entry, error) {
			if p.Height != ledger.height+1 || p.Previous != ledger.previous {
				return Entry{}, errors.New("phase fixture parent mismatch")
			}
			if err := VerifyActor(h.cfg, p.Command, "clock"); err != nil {
				return Entry{}, err
			}
			return Entry{Network: h.cfg.Network, Domain: "MS0", Height: p.Height, Previous: p.Previous,
				Timestamp: p.Timestamp, CommandHash: CommandHash(p.Command), StateRoot: Hash([]string{"phase", p.Command.ID}),
				Event: Event{Type: "clock_noop", ID: p.Command.ID}}, nil
		},
		Persist: func(s PBFTPersistent) error {
			if ledger.fail != nil && ledger.fail(s) {
				return errors.New("injected durable metadata failure")
			}
			ledger.saved = clonePBFT(s)
			return nil
		},
		Execute: func(d PBFTDecision) (Vote, error) {
			if err := VerifyPBFTDecision(h.cfg, d); err != nil {
				return Vote{}, err
			}
			entry := d.Prepared.PrePrepare.Value.Entry
			if entry.Height == ledger.height+1 && entry.Previous == ledger.previous {
				ledger.height++
				ledger.previous = EntryHash(entry)
				ledger.executed++
			} else if entry.Height != ledger.height || EntryHash(entry) != ledger.previous {
				return Vote{}, errors.New("phase fixture conflicting execution")
			}
			return Vote{Entry: entry}, nil
		},
		History:       func(uint64) ([]PBFTDecision, error) { return nil, nil },
		NextTimestamp: func() uint64 { return uint64(time.Now().UnixMilli()) },
	}
	return h, e, ledger
}

func pbftPhaseProposal(t *testing.T, h *harness, e *PBFTEngine, id string, view uint64) PBFTPrePrepare {
	t.Helper()
	p := Proposal{Height: e.persistent.Height, Previous: e.persistent.Previous, Timestamp: uint64(time.Now().UnixMilli()), Command: pbftTick(h, id, 0)}
	entry, err := e.hooks.Evaluate(p)
	if err != nil {
		t.Fatal(err)
	}
	v := PBFTVote{Network: h.cfg.Network, Domain: "MS0", View: view, Height: p.Height, Previous: p.Previous,
		Digest: EntryHash(entry), Stage: PBFTPrePrepareStage, Member: PBFTLeader(h.cfg, "MS0", view)}
	return PBFTPrePrepare{Vote: SignPBFTVote(v, h.members["MS0"][v.Member]), Value: PBFTValue{Proposal: p, Entry: entry}}
}

func pbftPhaseVote(h *harness, p PBFTPrePrepare, member int, stage string) PBFTVote {
	v := p.Vote
	v.Stage = stage
	v.Member = h.cfg.Committees["MS0"].Members[member].ID
	return SignPBFTVote(v, h.members["MS0"][v.Member])
}

func pbftPhaseHandle(t *testing.T, e *PBFTEngine, env PBFTEnvelope) []PBFTEnvelope {
	t.Helper()
	out, err := e.handleLocked(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func pbftPhasePrepared(t *testing.T, h *harness, e *PBFTEngine, p PBFTPrePrepare) {
	t.Helper()
	pbftPhaseHandle(t, e, PBFTEnvelope{PrePrepare: &p})
	for _, index := range []int{0, 1} {
		v := pbftPhaseVote(h, p, index, PBFTPrepareStage)
		pbftPhaseHandle(t, e, PBFTEnvelope{Prepare: &v})
	}
	if e.persistent.Prepared == nil || e.persistent.Round.OwnCommit == nil {
		t.Fatal("prepared quorum did not produce a durable COMMIT")
	}
}

func TestPBFTSingleFollowerSubmissionGossipsToPrimary(t *testing.T) {
	h, members, _ := pbftNetworkFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	invalid := pbftTick(h, "forged-backup-request", 0)
	invalid.Signature = "00"
	if _, _, err := members[3].replica.consensus.Submit(ctx, invalid); err == nil {
		t.Fatal("one backup accepted an unauthenticated request for gossip")
	}
	if members[3].replica.consensus.Snapshot().Pending != nil {
		t.Fatal("unauthenticated request became a pending consensus command")
	}
	// No client multicast: only a backup initially receives this request.
	d, receipt, err := members[3].replica.consensus.Submit(ctx, pbftTick(h, "single-backup-request", 0))
	if err != nil || VerifyPBFTDecision(h.cfg, d) != nil {
		t.Fatal("a valid request submitted to one backup did not reach consensus", err)
	}
	if receipt.Entry.CommandHash != d.Prepared.PrePrepare.Value.Entry.CommandHash {
		t.Fatal("backup returned an unrelated execution receipt")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		complete := true
		for _, member := range members {
			if member.replica.Snapshot().Height != 1 {
				complete = false
			}
		}
		if complete {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("single-backup request did not execute on all four replicas")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPBFTShuffledDuplicatesAndEquivocationPreserveOneDecision(t *testing.T) {
	h, e, ledger := pbftPhaseFixture(t)
	p := pbftPhaseProposal(t, h, e, "shuffled-votes", 0)
	// COMMIT can arrive first, but cannot execute without the independent
	// PREPARE quorum and a locally evaluated primary proposal.
	for _, index := range []int{1, 0} {
		v := pbftPhaseVote(h, p, index, PBFTCommitStage)
		pbftPhaseHandle(t, e, PBFTEnvelope{Commit: &v})
	}
	prepare := pbftPhaseVote(h, p, 0, PBFTPrepareStage)
	pbftPhaseHandle(t, e, PBFTEnvelope{Prepare: &prepare})
	pbftPhaseHandle(t, e, PBFTEnvelope{Prepare: &prepare})
	if len(e.persistent.Round.Prepares) != 1 || ledger.executed != 0 {
		t.Fatal("duplicate votes counted toward quorum or early votes executed")
	}
	conflict := pbftPhaseProposal(t, h, e, "conflicting-request", 0)
	conflictingVote := pbftPhaseVote(h, conflict, 0, PBFTPrepareStage)
	before := Hash(e.persistent)
	if _, err := e.handleLocked(PBFTEnvelope{Prepare: &conflictingVote}); err == nil || Hash(e.persistent) != before {
		t.Fatal("a member's conflicting vote replaced its first vote")
	}
	pbftPhaseHandle(t, e, PBFTEnvelope{PrePrepare: &p})
	if ledger.executed != 0 || e.persistent.Prepared != nil {
		t.Fatal("two PREPARE votes or early COMMIT votes were sufficient")
	}
	before = Hash(e.persistent)
	if _, err := e.handleLocked(PBFTEnvelope{PrePrepare: &conflict}); err == nil || Hash(e.persistent) != before {
		t.Fatal("equivocating primary changed the accepted proposal")
	}
	pbftPhaseHandle(t, e, PBFTEnvelope{PrePrepare: &p})
	if len(e.persistent.Round.Prepares) != 2 {
		t.Fatal("duplicate PRE-PREPARE generated an additional voting identity")
	}
	lastPrepare := pbftPhaseVote(h, p, 1, PBFTPrepareStage)
	pbftPhaseHandle(t, e, PBFTEnvelope{Prepare: &lastPrepare})
	if ledger.executed != 1 || ledger.height != 1 || e.persistent.Height != 2 {
		t.Fatal("shuffled valid quorums did not execute exactly once")
	}
	d := *e.persistent.LastDecision
	pbftPhaseHandle(t, e, PBFTEnvelope{Decision: &d})
	if ledger.executed != 1 {
		t.Fatal("a repeated decided message executed twice")
	}
}

func TestPBFTPreparedLockSurvivesRestartAndCertifiedViewChange(t *testing.T) {
	h, e, ledger := pbftPhaseFixture(t)
	p := pbftPhaseProposal(t, h, e, "prepared-before-outage", 0)
	pbftPhasePrepared(t, h, e, p)
	if ledger.executed != 0 {
		t.Fatal("PREPARE quorum executed without a COMMIT quorum")
	}
	// Actual constructor restoration verifies the durable own-COMMIT and its
	// prepared evidence before a restarted replica may retransmit anything.
	restored := clonePBFT(ledger.saved)
	r, err := NewPBFTEngine(h.cfg, "MS0", e.member, e.key, &restored, e.hooks)
	if err != nil {
		t.Fatal("valid prepared metadata could not be restored", err)
	}
	s := r.Snapshot()
	r.Close()
	if s.Prepared == nil || s.Round.OwnCommit == nil || s.Prepared.PrePrepare.Vote.Digest != p.Vote.Digest {
		t.Fatal("restart discarded the prepared lock or durable COMMIT")
	}
	ownChange, err := e.beginViewChangeLocked(1)
	if err != nil || ownChange.Prepared == nil {
		t.Fatal("view change discarded prepared evidence", err)
	}
	changes := []PBFTViewChange{ownChange}
	for _, index := range []int{0, 1} {
		member := h.cfg.Committees["MS0"].Members[index].ID
		v := PBFTViewChange{Network: h.cfg.Network, Domain: "MS0", View: 1, Height: 1,
			Previous: p.Vote.Previous, Member: member, Prepared: e.persistent.Prepared}
		changes = append(changes, SignPBFTViewChange(v, h.members["MS0"][member]))
	}
	value := p.Value
	nv := PBFTNewView{Network: h.cfg.Network, Domain: "MS0", View: 1, Height: 1, Previous: p.Vote.Previous,
		Member: PBFTLeader(h.cfg, "MS0", 1), Changes: changes, Value: &value}
	nv = SignPBFTNewView(nv, h.members["MS0"][nv.Member])
	pbftPhaseHandle(t, e, PBFTEnvelope{NewView: &nv})
	conflict := pbftPhaseProposal(t, h, e, "replacement-primary-conflict", 1)
	before := Hash(e.persistent)
	if _, err := e.handleLocked(PBFTEnvelope{PrePrepare: &conflict}); err == nil || Hash(e.persistent) != before {
		t.Fatal("new primary escaped the certified prepared value")
	}
	carried := p
	carried.Vote.View = 1
	carried.Vote.Member = nv.Member
	carried.Vote = SignPBFTVote(carried.Vote, h.members["MS0"][nv.Member])
	pbftPhaseHandle(t, e, PBFTEnvelope{PrePrepare: &carried})
	prepare := clonePBFT(*e.persistent.Round.OwnPrepare)
	pbftPhaseHandle(t, e, PBFTEnvelope{NewView: &nv})
	if e.persistent.Round.OwnPrepare == nil || Hash(*e.persistent.Round.OwnPrepare) != Hash(prepare) {
		t.Fatal("duplicate NEW-VIEW erased the current-view voting lock")
	}
	badNewView := clonePBFT(nv)
	badValue := conflict.Value
	badNewView.Value = &badValue
	badNewView = SignPBFTNewView(badNewView, h.members["MS0"][nv.Member])
	if VerifyPBFTNewView(h.cfg, badNewView) == nil {
		t.Fatal("signed NEW-VIEW replaced a highest prepared value")
	}
	for _, index := range []int{0, 1} {
		v := pbftPhaseVote(h, carried, index, PBFTPrepareStage)
		pbftPhaseHandle(t, e, PBFTEnvelope{Prepare: &v})
	}
	for _, index := range []int{1, 0} {
		v := pbftPhaseVote(h, carried, index, PBFTCommitStage)
		pbftPhaseHandle(t, e, PBFTEnvelope{Commit: &v})
	}
	if ledger.executed != 1 || ledger.previous != EntryHash(p.Value.Entry) || e.persistent.LastDecision.Prepared.PrePrepare.Vote.View != 1 {
		t.Fatal("replacement view did not commit the original prepared request exactly once")
	}
}

func TestPBFTDurableDecisionRecoversInterruptedExecutionExactlyOnce(t *testing.T) {
	h, e, ledger := pbftPhaseFixture(t)
	p := pbftPhaseProposal(t, h, e, "decision-execution-crash", 0)
	pbftPhasePrepared(t, h, e, p)
	execute := e.hooks.Execute
	e.hooks.Execute = func(PBFTDecision) (Vote, error) {
		return Vote{}, errors.New("crash between durable decision and ledger execution")
	}
	first := pbftPhaseVote(h, p, 0, PBFTCommitStage)
	pbftPhaseHandle(t, e, PBFTEnvelope{Commit: &first})
	last := pbftPhaseVote(h, p, 1, PBFTCommitStage)
	if _, err := e.handleLocked(PBFTEnvelope{Commit: &last}); err == nil {
		t.Fatal("injected interrupted execution was ignored")
	}
	if ledger.executed != 0 || ledger.saved.LastDecision == nil || VerifyPBFTDecision(h.cfg, *ledger.saved.LastDecision) != nil {
		t.Fatal("execution began before the commit quorum was durably recorded")
	}
	e.hooks.Execute = execute
	restored := clonePBFT(ledger.saved)
	r, err := NewPBFTEngine(h.cfg, "MS0", e.member, e.key, &restored, e.hooks)
	if err != nil {
		t.Fatal("durable decision could not recover interrupted execution", err)
	}
	if r.Snapshot().Height != 2 || ledger.executed != 1 {
		r.Close()
		t.Fatal("recovery did not execute and advance the interrupted decision")
	}
	r.Close()
	// A second restart reopens the already committed decision; the ledger callback
	// must return its historical receipt rather than applying its effect again.
	restored = clonePBFT(ledger.saved)
	r, err = NewPBFTEngine(h.cfg, "MS0", e.member, e.key, &restored, e.hooks)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if ledger.executed != 1 {
		t.Fatal("repeated restoration executed the committed decision twice")
	}
}

func TestPBFTDurableMetadataFailureStopsSafetyVotesAndExecution(t *testing.T) {
	t.Run("initialization", func(t *testing.T) {
		h, e, ledger := pbftPhaseFixture(t)
		ledger.fail = func(PBFTPersistent) bool { return true }
		if r, err := NewPBFTEngine(h.cfg, "MS0", e.member, e.key, nil, e.hooks); err == nil {
			r.Close()
			t.Fatal("replica started without durable initial consensus metadata")
		}
	})
	for _, stage := range []string{"prepare", "commit", "decision"} {
		t.Run(stage, func(t *testing.T) {
			h, e, ledger := pbftPhaseFixture(t)
			p := pbftPhaseProposal(t, h, e, "disk-failure-"+stage, 0)
			ledger.fail = func(s PBFTPersistent) bool {
				switch stage {
				case "prepare":
					return s.Round.OwnPrepare != nil
				case "commit":
					return s.Round.OwnCommit != nil
				default:
					return s.LastDecision != nil
				}
			}
			out, err := e.handleLocked(PBFTEnvelope{PrePrepare: &p})
			if stage != "prepare" {
				if err != nil {
					t.Fatal(err)
				}
				for _, index := range []int{0, 1} {
					v := pbftPhaseVote(h, p, index, PBFTPrepareStage)
					out, err = e.handleLocked(PBFTEnvelope{Prepare: &v})
				}
			}
			if stage == "decision" {
				if err != nil {
					t.Fatal(err)
				}
				for _, index := range []int{0, 1} {
					v := pbftPhaseVote(h, p, index, PBFTCommitStage)
					out, err = e.handleLocked(PBFTEnvelope{Commit: &v})
				}
			}
			if err == nil || len(out) != 0 || !e.stopped || ledger.executed != 0 {
				t.Fatal("failed durable write emitted a safety vote or executed a decision")
			}
			if err := e.Handle(PBFTEnvelope{PrePrepare: &p}); err == nil {
				t.Fatal("failed persistence allowed the engine to continue voting")
			}
		})
	}
}

func TestPBFTRejectsCorruptRestoredVotingMetadata(t *testing.T) {
	h, e, ledger := pbftPhaseFixture(t)
	p := pbftPhaseProposal(t, h, e, "restore-validation", 0)
	pbftPhasePrepared(t, h, e, p)
	valid := clonePBFT(ledger.saved)
	mutations := map[string]func(*PBFTPersistent){
		"forged remote prepare":    func(s *PBFTPersistent) { s.Round.Prepares[0].Signature = "00" },
		"duplicate remote prepare": func(s *PBFTPersistent) { s.Round.Prepares = append(s.Round.Prepares, s.Round.Prepares[0]) },
		"forged remote commit":     func(s *PBFTPersistent) { s.Round.Commits[0].Signature = "00" },
		"remote vote wrong view": func(s *PBFTPersistent) {
			v := s.Round.Prepares[0]
			v.View++
			s.Round.Prepares[0] = SignPBFTVote(v, h.members["MS0"][v.Member])
		},
		"own prepare missing proposal":       func(s *PBFTPersistent) { s.Round.PrePrepare = nil },
		"own commit missing prepared quorum": func(s *PBFTPersistent) { s.Prepared = nil },
		"own commit conflicting digest": func(s *PBFTPersistent) {
			v := *s.Round.OwnCommit
			v.Digest = Hash("conflicting-durable-commit")
			v = SignPBFTVote(v, h.members["MS0"][v.Member])
			s.Round.OwnCommit = &v
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s := clonePBFT(valid)
			mutate(&s)
			r, err := NewPBFTEngine(h.cfg, "MS0", e.member, e.key, &s, e.hooks)
			if err == nil {
				r.Close()
				t.Fatal("corrupt metadata restored into a voting engine")
			}
			if ledger.executed != 0 {
				t.Fatal("corrupt metadata invoked ledger execution")
			}
		})
	}
}
