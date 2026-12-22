package rfchain

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"
)

func signedBatchFixture(t *testing.T, count int) (Config, map[string]ed25519.PrivateKey, *State, Command, Certificate) {
	t.Helper()
	cfg, keys, _, transactions := executedBlockFixture(t, count)
	cfg.Consensus, cfg.BatchCapacity = "pbft-v3", MaxBatchTransactions
	state := NewState(cfg, "TS0")
	previous := genesisHash(cfg, "TS0", state)
	state.Clock = 1760000000000
	batch := Command{Type: OpBatch, ID: "fixture-batch", Batch: make([]Command, count)}
	for index, transaction := range transactions {
		batch.Batch[index] = transaction.Command
	}
	next, event, err := state.Apply(cfg, batch)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Network: cfg.Network, Domain: "TS0", Height: 1, Previous: previous, Timestamp: state.Clock,
		CommandHash: CommandHash(batch), StateRoot: next.Root(), Event: event}
	proposal := Proposal{Height: 1, Previous: previous, Timestamp: entry.Timestamp, Command: batch}
	vote := PBFTVote{Network: cfg.Network, Domain: "TS0", Height: 1, Previous: previous, Digest: EntryHash(entry),
		Stage: PBFTPrePrepareStage, Member: PBFTLeader(cfg, "TS0", 0)}
	decision := PBFTDecision{Prepared: PBFTPrepared{PrePrepare: PBFTPrePrepare{
		Vote: SignPBFTVote(vote, keys[vote.Member]), Value: PBFTValue{Proposal: proposal, Entry: entry}}}}
	for _, member := range cfg.Committees["TS0"].Members[:3] {
		v := vote
		v.Member, v.Stage = member.ID, PBFTPrepareStage
		decision.Prepared.Prepares = append(decision.Prepared.Prepares, SignPBFTVote(v, keys[member.ID]))
		v.Stage = PBFTCommitStage
		decision.Commits = append(decision.Commits, SignPBFTVote(v, keys[member.ID]))
	}
	block, err := NewBlockProof(entry, batch)
	if err != nil {
		t.Fatal(err)
	}
	certificate := Certificate{Phase: "final", Entry: entry, Block: block, PBFT: &decision}
	for _, member := range cfg.Committees["TS0"].Members[:3] {
		certificate.Signatures = append(certificate.Signatures, SignBlockHeader(block.Header, member.ID, keys[member.ID]))
	}
	if err = VerifyCertificate(cfg, certificate); err != nil {
		t.Fatal(err)
	}
	return cfg, keys, state, batch, certificate
}

func TestBatchAtomicExecutionAuthenticationAndReplay(t *testing.T) {
	cfg, _, state, batch, parent := signedBatchFixture(t, 3)
	before := state.Root()
	next, event, err := state.Apply(cfg, batch)
	if err != nil || state.Root() != before || next.Accounts["alice"] != "99970" || next.Accounts["bob"] != "30" || len(event.Batch) != 3 {
		t.Fatal("batch changed original state or executed incorrectly", err)
	}
	if next.Root() != parent.Entry.StateRoot {
		t.Fatal("batch result differs from finalized parent state")
	}
	replayed, replayEvent, err := next.Apply(cfg, batch)
	if err != nil || replayed.Root() != next.Root() || Hash(replayEvent) != Hash(event) {
		t.Fatal("whole batch replay was not idempotent", err)
	}
	for index, child := range batch.Batch {
		childState, childEvent, err := next.Apply(cfg, child)
		if err != nil || childState.Root() != next.Root() || Hash(childEvent) != Hash(event.Batch[index]) {
			t.Fatal("individual child replay changed finalized state", err)
		}
	}
	var changed Command
	if err = copyWire(batch, &changed); err != nil {
		t.Fatal(err)
	}
	changed.Batch[2].Signature = "00"
	if failed, _, err := state.Apply(cfg, changed); err == nil || failed != nil || state.Root() != before {
		t.Fatal("invalid final child escaped atomic rollback")
	}
	changed = batch
	changed.ID = "other-envelope"
	if failed, _, err := next.Apply(cfg, changed); err == nil || failed != nil {
		t.Fatal("already finalized children entered a new batch")
	}
	changed = batch
	changed.Batch = batch.Batch[:2]
	if failed, _, err := next.Apply(cfg, changed); err == nil || failed != nil {
		t.Fatal("reused parent ID accepted different contents")
	}
}

func TestBatchRejectsCapacityNestingAndConflictingIDs(t *testing.T) {
	cfg, _, state, batch, _ := signedBatchFixture(t, 3)
	mutations := map[string]func(*Command){
		"empty":                     func(c *Command) { c.Batch = nil },
		"empty parent ID":           func(c *Command) { c.ID = "" },
		"empty child ID":            func(c *Command) { c.Batch[1].ID = "" },
		"duplicate child ID":        func(c *Command) { c.Batch[1].ID = c.Batch[0].ID },
		"parent child ID collision": func(c *Command) { c.Batch[1].ID = c.ID },
		"nested operation":          func(c *Command) { c.Batch[1].Type = OpBatch },
		"hidden nested children":    func(c *Command) { c.Batch[1].Batch = []Command{c.Batch[0]} },
		"signed envelope":           func(c *Command) { c.Actor, c.Signature = "alice", "00" },
		"envelope payment":          func(c *Command) { c.Payment = c.Batch[0].Payment },
	}
	for name, mutation := range mutations {
		t.Run(name, func(t *testing.T) {
			var changed Command
			_ = copyWire(batch, &changed)
			mutation(&changed)
			before := state.Root()
			if next, _, err := state.Apply(cfg, changed); err == nil || next != nil || state.Root() != before {
				t.Fatal("accepted malformed batch or changed supplied state")
			}
		})
	}
	for _, capacity := range []int{0, 1, 2, -1, MaxBatchTransactions + 1} {
		t.Run(fmt.Sprintf("capacity-%d", capacity), func(t *testing.T) {
			changed := cfg
			changed.BatchCapacity = capacity
			if next, _, err := state.Apply(changed, batch); err == nil || next != nil {
				t.Fatal("accepted disabled or exceeded batch capacity")
			}
		})
	}
}

func TestBatchRealChildMerkleReceiptsAndCompactQuorums(t *testing.T) {
	for _, count := range []int{1, 2, 3, 7, 33} {
		t.Run(fmt.Sprintf("children-%d", count), func(t *testing.T) {
			cfg, _, _, batch, parent := signedBatchFixture(t, count)
			children, err := NewBatchCertificates(cfg, parent)
			if err != nil || len(children) != count {
				t.Fatal("failed to derive child receipts", err)
			}
			for index, child := range children {
				if child.PBFT != nil || child.BatchPBFT == nil || child.Block.LeafIndex != uint64(index) || child.Block.Header.TransactionsCount != uint64(count) || child.Entry.CommandHash != CommandHash(batch.Batch[index]) || child.Block.Header.ConsensusEntryHash != EntryHash(parent.Entry) || BlockHeaderHash(child.Block.Header) != BlockHeaderHash(parent.Block.Header) {
					t.Fatal("child lacks actual selected inclusion and bound parent finality")
				}
				if err = VerifyCertificate(cfg, child); err != nil {
					t.Fatal(err)
				}
				ordinary, err := BuildBlockProof(parent.Block.Header, func() []ExecutedTransaction {
					body, _ := validateBatchExecution(batch, parent.Entry.Event)
					return body
				}(), uint64(index))
				if err != nil || Hash(ordinary) != Hash(*child.Block) {
					t.Fatal("shared Merkle levels differ from independent builder", err)
				}
			}
			children[0].BatchPBFT.Prepares[0].Signature = "00"
			children[0].Block.Transaction.Command.ID = "mutated-returned-child"
			if VerifyCertificate(cfg, parent) != nil || (count > 1 && VerifyCertificate(cfg, children[1]) != nil) {
				t.Fatal("returned receipts share mutable wire data")
			}
		})
	}
}

func TestBatchCapacity2000ProducesEveryActualInclusion(t *testing.T) {
	// This is a capacity and inclusion test, not a timed throughput experiment.
	cfg, _, _, _, parent := signedBatchFixture(t, MaxBatchTransactions)
	children, err := NewBatchCertificates(cfg, parent)
	if err != nil || len(children) != MaxBatchTransactions {
		t.Fatal("capacity-2000 batch failed", err)
	}
	for index, child := range children {
		if child.Block.LeafIndex != uint64(index) || child.Block.Header.TransactionsCount != MaxBatchTransactions || VerifyCertificate(cfg, child) != nil {
			t.Fatalf("invalid capacity-2000 leaf %d", index)
		}
	}
}

func TestBatchRejectsCompactProofAndParentBodyTampering(t *testing.T) {
	cfg, keys, _, _, parent := signedBatchFixture(t, 3)
	children, err := NewBatchCertificates(cfg, parent)
	if err != nil {
		t.Fatal(err)
	}
	resignContext := func(c *Certificate, mutate func(*PBFTVote)) {
		mutate(&c.BatchPBFT.PrePrepare)
		c.BatchPBFT.PrePrepare = SignPBFTVote(c.BatchPBFT.PrePrepare, keys[c.BatchPBFT.PrePrepare.Member])
		for index, vote := range c.BatchPBFT.Prepares {
			mutate(&vote)
			c.BatchPBFT.Prepares[index] = SignPBFTVote(vote, keys[vote.Member])
		}
		for index, vote := range c.BatchPBFT.Commits {
			mutate(&vote)
			c.BatchPBFT.Commits[index] = SignPBFTVote(vote, keys[vote.Member])
		}
	}
	mutations := map[string]func(*Certificate){
		"missing compact proof":            func(c *Certificate) { c.BatchPBFT = nil },
		"ambiguous full and compact":       func(c *Certificate) { c.PBFT = parent.PBFT },
		"forged primary":                   func(c *Certificate) { c.BatchPBFT.PrePrepare.Signature = "00" },
		"wrong digest signed all stages":   func(c *Certificate) { resignContext(c, func(v *PBFTVote) { v.Digest = Hash("other-parent-entry") }) },
		"wrong height signed all stages":   func(c *Certificate) { resignContext(c, func(v *PBFTVote) { v.Height++ }) },
		"wrong previous signed all stages": func(c *Certificate) { resignContext(c, func(v *PBFTVote) { v.Previous = Hash("other-chain") }) },
		"wrong network signed all stages":  func(c *Certificate) { resignContext(c, func(v *PBFTVote) { v.Network = "other-network" }) },
		"wrong domain signed all stages":   func(c *Certificate) { resignContext(c, func(v *PBFTVote) { v.Domain = "other-domain" }) },
		"wrong primary signed": func(c *Certificate) {
			c.BatchPBFT.PrePrepare.Member = cfg.Committees["TS0"].Members[1].ID
			c.BatchPBFT.PrePrepare = SignPBFTVote(c.BatchPBFT.PrePrepare, keys[c.BatchPBFT.PrePrepare.Member])
		},
		"duplicate prepare":           func(c *Certificate) { c.BatchPBFT.Prepares[1] = c.BatchPBFT.Prepares[0] },
		"duplicate commit":            func(c *Certificate) { c.BatchPBFT.Commits[1] = c.BatchPBFT.Commits[0] },
		"two prepares":                func(c *Certificate) { c.BatchPBFT.Prepares = c.BatchPBFT.Prepares[:2] },
		"two commits":                 func(c *Certificate) { c.BatchPBFT.Commits = c.BatchPBFT.Commits[:2] },
		"two executed header signers": func(c *Certificate) { c.Signatures = c.Signatures[:2] },
		"prepare used as commit":      func(c *Certificate) { c.BatchPBFT.Commits[0] = c.BatchPBFT.Prepares[0] },
		"wrong selected event":        func(c *Certificate) { c.Entry.Event = children[1].Entry.Event },
		"wrong selected index":        func(c *Certificate) { c.Block.LeafIndex = 1 },
		"header consensus digest":     func(c *Certificate) { c.Block.Header.ConsensusEntryHash = Hash("other-batch") },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			var child Certificate
			_ = copyWire(children[0], &child)
			mutate(&child)
			if VerifyCertificate(cfg, child) == nil {
				t.Fatal("accepted changed compact context, quorum or selected leaf")
			}
		})
	}
	for name, mutate := range map[string]func(*Certificate){
		"body event":              func(c *Certificate) { c.Block.Transaction.Event.Batch[1].Type = "paid" },
		"body command":            func(c *Certificate) { c.Block.Transaction.Command.Batch[1].ID = "other-command" },
		"aggregate path":          func(c *Certificate) { c.Block.Path = []MerkleStep{{Hash: Hash("fictitious-leaf")}} },
		"aggregate index":         func(c *Certificate) { c.Block.LeafIndex = 1 },
		"aggregate count":         func(c *Certificate) { c.Block.Header.TransactionsCount++ },
		"aggregate compact proof": func(c *Certificate) { c.BatchPBFT = children[0].BatchPBFT },
	} {
		t.Run("parent-"+name, func(t *testing.T) {
			var changed Certificate
			_ = copyWire(parent, &changed)
			mutate(&changed)
			if VerifyCertificate(cfg, changed) == nil {
				t.Fatal("accepted changed parent transport body")
			}
		})
	}
}

func TestBatchActualFourReplicaCommitReplayAndRestart(t *testing.T) {
	h, members, client := pbftNetworkFixture(t, 8)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	commands := []Command{pbftTick(h, "actual-batch-0", 0), pbftTick(h, "actual-batch-1", 0), pbftTick(h, "actual-batch-2", 0)}
	certificates, err := client.CommitBatch(ctx, "MS0", commands)
	if err != nil || len(certificates) != 3 {
		t.Fatal("actual PBFT batch failed", err)
	}
	head := BlockHeaderHash(certificates[0].Block.Header)
	for index, certificate := range certificates {
		if VerifyCertificate(h.cfg, certificate) != nil || certificate.BatchPBFT == nil || certificate.PBFT != nil || certificate.Block.LeafIndex != uint64(index) || certificate.Block.Header.TransactionsCount != 3 || BlockHeaderHash(certificate.Block.Header) != head {
			t.Fatal("actual peer receipt lacks authentic shared batch finality")
		}
	}
	for _, member := range members {
		snapshot := member.replica.Snapshot()
		if snapshot.Height != 1 || snapshot.Hash != head || snapshot.State.Clock != certificates[0].Entry.Timestamp {
			t.Fatal("batch finalized multiple blocks or replicas disagreed")
		}
	}
	again, err := client.CommitBatch(ctx, "MS0", commands)
	if err != nil || len(again) != 3 || BlockHeaderHash(again[0].Block.Header) != head {
		t.Fatal("actual whole batch replay changed finalized block", err)
	}
	for index, member := range members {
		member.down.Store(true)
		member.mu.Lock()
		if err := member.replica.Close(); err != nil {
			member.mu.Unlock()
			t.Fatal(err)
		}
		registered := h.cfg.Committees["MS0"].Members[index]
		member.replica, err = NewReplica(h.cfg, "MS0", registered.ID, h.members["MS0"][registered.ID], member.path)
		member.mu.Unlock()
		if err != nil {
			t.Fatal("batch journal did not restore", err)
		}
		member.down.Store(false)
	}
	for index, command := range commands {
		recovered, err := client.Commit(ctx, "MS0", command)
		if err != nil || BlockHeaderHash(recovered.Block.Header) != head || recovered.Block.LeafIndex != uint64(index) || recovered.BatchPBFT == nil {
			t.Fatal("individual child replay after restore did not recover original finality", err)
		}
	}
	for _, member := range members {
		if member.replica.Snapshot().Height != 1 {
			t.Fatal("individual historical replay created another block")
		}
	}
}

func TestBatchClientRejectsNestedSingletonBeforeSubmission(t *testing.T) {
	h := fixture(t)
	h.cfg.Consensus, h.cfg.BatchCapacity = "pbft-v3", 8
	client := NewClient(h.cfg)
	ordinary := pbftTick(h, "ordinary-client-input", 0)
	nested := Command{Type: OpBatch, ID: "already-formed-envelope", Batch: []Command{ordinary}}
	hidden := ordinary
	hidden.Batch = []Command{ordinary}
	for name, commands := range map[string][]Command{
		"singleton envelope":        {nested},
		"singleton hidden children": {hidden},
		"envelope first":            {nested, ordinary},
		"envelope last":             {ordinary, nested},
		"hidden children last":      {ordinary, hidden},
	} {
		t.Run(name, func(t *testing.T) {
			// No committee URL exists. Requiring the preflight error proves this
			// failed before transport or the singleton normal-Commit shortcut.
			certificates, err := client.CommitBatch(context.Background(), "MS0", commands)
			if err == nil || err.Error() != "batch inputs must be individual commands" || certificates != nil {
				t.Fatal("nested batch input reached submission", err)
			}
		})
	}
}
