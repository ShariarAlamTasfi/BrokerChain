package rfchain

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/boltdb/bolt"
	"sort"
	"sync"
	"time"
)

func proposalTime(p Proposal) uint64 {
	if p.Timestamp != 0 {
		return p.Timestamp
	}
	return p.Height
}
func applyCommittedTransition(cfg Config, state *State, command Command, timestamp uint64) (*State, Event, error) {
	if cfg.Consensus != "pbft-v3" {
		return state.Apply(cfg, command)
	}
	if timestamp <= state.Clock {
		return nil, Event{}, errors.New("block timestamp must advance committed time")
	}
	before, err := state.clone()
	if err != nil {
		return nil, Event{}, err
	}
	before.Clock = timestamp
	return before.Apply(cfg, command)
}
func (r *Replica) entryChainHash(entry Entry, command Command) string {
	if r.cfg.Consensus != "pbft-v3" {
		return EntryHash(entry)
	}
	block, err := NewBlockProof(entry, command)
	if err != nil {
		return ""
	}
	return BlockHeaderHash(block.Header)
}
func (r *Replica) verifyJournalRequest(req CommitRequest) error {
	if r.cfg.Consensus != "pbft-v3" {
		return VerifyPrepareCertificate(r.cfg, req.Certificate)
	}
	if req.Decision == nil {
		return errors.New("missing journal PBFT decision")
	}
	if err := VerifyPBFTDecision(r.cfg, *req.Decision); err != nil {
		return err
	}
	value := req.Decision.Prepared.PrePrepare.Value
	if Hash(value.Entry) != Hash(req.Certificate.Entry) || Hash(value.Proposal.Command) != Hash(req.Command) {
		return errors.New("journal PBFT decision mismatch")
	}
	return nil
}
func (r *Replica) evaluatePBFT(p Proposal) (Entry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || p.Height != r.head.Height+1 || p.Previous != r.head.Hash {
		return Entry{}, errors.New("proposal does not extend local committed head")
	}
	if p.Timestamp == 0 || p.Timestamp > uint64(time.Now().Add(250*time.Millisecond).UnixMilli()) {
		return Entry{}, errors.New("invalid consensus timestamp")
	}
	if r.head.Latest != nil && p.Timestamp <= r.head.Latest.Certificate.Entry.Timestamp {
		return Entry{}, errors.New("nonmonotonic consensus timestamp")
	}
	next, event, err := applyCommittedTransition(r.cfg, r.head.State, p.Command, p.Timestamp)
	if err != nil {
		return Entry{}, err
	}
	entry := Entry{Network: r.cfg.Network, Domain: r.domain, Height: p.Height, Previous: p.Previous, Timestamp: p.Timestamp, CommandHash: CommandHash(p.Command), StateRoot: next.Root(), Event: event}
	if _, err = NewBlockProof(entry, p.Command); err != nil {
		return Entry{}, err
	}
	return entry, nil
}
func (r *Replica) startPBFT() error {
	var restored PBFTPersistent
	if err := r.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(replicaBucket).Get(consensusKey)
		if raw == nil {
			return nil
		}
		return decodeStored(raw, &restored)
	}); err != nil {
		return err
	}
	callbacks := PBFTCallbacks{
		Head:     func() (uint64, string) { r.mu.Lock(); defer r.mu.Unlock(); return r.head.Height, r.head.Hash },
		Evaluate: r.evaluatePBFT,
		NextTimestamp: func() uint64 {
			r.mu.Lock()
			defer r.mu.Unlock()
			now := uint64(time.Now().UnixMilli())
			if r.head.Latest != nil && now <= r.head.Latest.Certificate.Entry.Timestamp {
				now = r.head.Latest.Certificate.Entry.Timestamp + 1
			}
			return now
		},
		Persist: func(state PBFTPersistent) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.closed {
				return errors.New("replica closed")
			}
			b, err := json.Marshal(state)
			if err != nil {
				return err
			}
			return r.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(replicaBucket).Put(consensusKey, b) })
		},
		Execute: r.executePBFT,
		History: func(from uint64) ([]PBFTDecision, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			out := []PBFTDecision{}
			for h := from; h <= r.head.Height; h++ {
				req, err := r.committed(h)
				if err != nil {
					return nil, err
				}
				if req == nil || req.Decision == nil {
					return nil, errors.New("missing committed history")
				}
				out = append(out, *req.Decision)
			}
			return out, nil
		},
		Find: func(hash string) (*PBFTDecision, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			h := r.commandHeights[hash]
			if h == 0 {
				return nil, nil
			}
			req, err := r.committed(h)
			if err != nil {
				return nil, err
			}
			return req.Decision, nil
		},
	}
	var err error
	var prior *PBFTPersistent
	if restored.Version != 0 {
		prior = &restored
	}
	r.consensus, err = NewPBFTEngine(r.cfg, r.domain, r.member, r.key, prior, callbacks)
	return err
}
func (r *Replica) executePBFT(decision PBFTDecision) (Vote, error) {
	if err := VerifyPBFTDecision(r.cfg, decision); err != nil {
		return Vote{}, err
	}
	value := decision.Prepared.PrePrepare.Value
	entry, cmd := value.Entry, value.Proposal.Command
	block, err := NewBlockProof(entry, cmd)
	if err != nil {
		return Vote{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Vote{}, errors.New("replica closed")
	}
	if entry.Domain != r.domain {
		return Vote{}, errors.New("wrong PBFT decision domain")
	}
	if entry.Height <= r.head.Height {
		old, err := r.committed(entry.Height)
		if err != nil {
			return Vote{}, err
		}
		if old == nil || EntryHash(old.Certificate.Entry) != EntryHash(entry) || CommandHash(old.Command) != CommandHash(cmd) {
			return Vote{}, errors.New("historical decision conflict")
		}
		return Vote{Entry: entry, Block: block, Attestation: SignBlockHeader(block.Header, r.member, r.key)}, nil
	}
	if entry.Height != r.head.Height+1 || entry.Previous != r.head.Hash {
		return Vote{}, errors.New("PBFT decision missing parent")
	}
	next, event, err := applyCommittedTransition(r.cfg, r.head.State, cmd, entry.Timestamp)
	if err != nil {
		return Vote{}, err
	}
	expected := Entry{Network: r.cfg.Network, Domain: r.domain, Height: entry.Height, Previous: r.head.Hash, Timestamp: value.Proposal.Timestamp, CommandHash: CommandHash(cmd), StateRoot: next.Root(), Event: event}
	if EntryHash(entry) != EntryHash(expected) {
		return Vote{}, errors.New("PBFT decision differs from executed transition")
	}
	if r.head.Latest != nil && entry.Timestamp <= r.head.Latest.Certificate.Entry.Timestamp {
		return Vote{}, errors.New("PBFT timestamp moved backwards")
	}
	req := CommitRequest{Command: cmd, Certificate: Certificate{Phase: "pbft_commit", Entry: entry, Block: block}, Decision: &decision}
	head := durableReplica{Domain: r.domain, Member: r.member, ConfigHash: r.head.ConfigHash, Height: entry.Height, Hash: BlockHeaderHash(block.Header), State: next, Latest: &req}
	b, err := json.Marshal(req)
	if err != nil {
		return Vote{}, err
	}
	if err = r.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(replicaBucket)
		if err := bucket.Put(journalKey(entry.Height), b); err != nil {
			return err
		}
		return putHead(bucket, head)
	}); err != nil {
		return Vote{}, err
	}
	r.head = head
	r.commandHeights[entry.CommandHash] = entry.Height
	if cmd.Type == OpBatch {
		for _, child := range cmd.Batch {
			r.commandHeights[CommandHash(child)] = entry.Height
		}
	}
	return Vote{Entry: entry, Block: block, Attestation: SignBlockHeader(block.Header, r.member, r.key)}, nil
}
func (c *Client) commitPBFT(ctx context.Context, domain string, command Command) (Certificate, error) {
	committee, ok := c.cfg.Committees[domain]
	if !ok {
		return Certificate{}, errors.New("unknown PBFT domain")
	}
	type result struct {
		member Member
		value  PBFTResult
		err    error
	}
	results := make(chan result, len(committee.Members))
	var wg sync.WaitGroup
	for _, member := range committee.Members {
		wg.Add(1)
		go func(m Member) {
			defer wg.Done()
			var v PBFTResult
			err := c.http(ctx, m, "/pbft/request", command, &v)
			results <- result{m, v, err}
		}(member)
	}
	go func() { wg.Wait(); close(results) }()
	groups := map[string]*Certificate{}
	errs := []string{}
	for item := range results {
		if item.err != nil {
			errs = append(errs, item.err.Error())
			continue
		}
		vote := item.value.Vote
		decision := item.value.Decision
		matchesRequest := vote.Entry.CommandHash == CommandHash(command)
		if !matchesRequest && decision.Prepared.PrePrepare.Value.Proposal.Command.Type == OpBatch {
			for _, child := range decision.Prepared.PrePrepare.Value.Proposal.Command.Batch {
				matchesRequest = matchesRequest || CommandHash(child) == CommandHash(command)
			}
		}
		if VerifyPBFTDecision(c.cfg, decision) != nil || VerifyBlockProof(vote.Entry, vote.Block) != nil || !matchesRequest || vote.Entry.Domain != domain || EntryHash(decision.Prepared.PrePrepare.Value.Entry) != EntryHash(vote.Entry) || vote.Attestation.Member != item.member.ID {
			errs = append(errs, "invalid PBFT result")
			continue
		}
		pub, _ := hex.DecodeString(item.member.PublicKey)
		sig, _ := hex.DecodeString(vote.Attestation.Signature)
		if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, blockHeaderBytes(vote.Block.Header), sig) {
			errs = append(errs, "invalid executed block signature")
			continue
		}
		key := BlockHeaderHash(vote.Block.Header)
		cert := groups[key]
		if cert == nil {
			cert = &Certificate{Phase: "final", Entry: vote.Entry, Block: vote.Block, PBFT: &decision}
			groups[key] = cert
		}
		cert.Signatures = append(cert.Signatures, vote.Attestation)
	}
	for _, cert := range groups {
		sort.Slice(cert.Signatures, func(i, j int) bool { return cert.Signatures[i].Member < cert.Signatures[j].Member })
		if VerifyCertificate(c.cfg, *cert) == nil {
			if cert.Entry.CommandHash != CommandHash(command) {
				children, err := NewBatchCertificates(c.cfg, *cert)
				if err != nil {
					return Certificate{}, err
				}
				for _, child := range children {
					if child.Entry.CommandHash == CommandHash(command) {
						return child, nil
					}
				}
				return Certificate{}, errors.New("batch replay omitted requested child")
			}
			return *cert, nil
		}
	}
	return Certificate{}, fmt.Errorf("no PBFT executed finality quorum: %v", errs)
}
func (c *Client) recoverPBFT(ctx context.Context, domain string) error {
	// A request to a reachable replica performs verified history catch-up before
	// voting; recovery is replicated by the engines rather than a client signer.
	committee, ok := c.cfg.Committees[domain]
	if !ok {
		return errors.New("unknown committee")
	}
	count := 0
	for _, m := range committee.Members {
		var status map[string]interface{}
		if c.http(ctx, m, "/pbft/status", nil, &status) == nil {
			count++
		}
	}
	if count < Quorum(len(committee.Members)) {
		return errors.New("PBFT quorum unavailable")
	}
	return nil
}
