package rfchain

import (
	"errors"
	"fmt"
)

// MaxBatchTransactions is an upper safety bound, not a claim that this machine
// sustains the paper's capacity or throughput. Config.BatchCapacity explicitly
// enables batching and may select a smaller actual block capacity.
const MaxBatchTransactions = 2000

// PBFTBatchFinality retains the signed PRE-PREPARE, PREPARE and COMMIT quorums
// for the parent batch. The executed header's ConsensusEntryHash binds their
// digest to its actual child Merkle root. A recipient verifies all three stages
// and the separate executed-header quorum without carrying every parent command
// and recursively copying every incoming cross-shard certificate.
type PBFTBatchFinality struct {
	PrePrepare PBFTVote   `json:"preprepare"`
	Prepares   []PBFTVote `json:"prepares"`
	Commits    []PBFTVote `json:"commits"`
}

func validateBatchCommand(command Command) error {
	if command.Type != OpBatch || command.ID == "" || len(command.Batch) == 0 || len(command.Batch) > MaxBatchTransactions {
		return errors.New("invalid batch type, ID or transaction count")
	}
	if command.Actor != "" || command.Signature != "" || command.BrokerSignature != "" || command.Payment != nil || command.BrokerID != "" || command.Value != "" || command.Liquid != "" || command.Gamma != 0 || command.Tick != 0 || len(command.Proofs) != 0 || command.Attempt != nil {
		return errors.New("batch envelope must contain only type, ID and children")
	}
	seen := map[string]bool{command.ID: true}
	for index, child := range command.Batch {
		if child.Type == OpBatch || len(child.Batch) != 0 {
			return fmt.Errorf("batch child %d: nested batch forbidden", index)
		}
		if child.ID == "" || seen[child.ID] {
			return fmt.Errorf("batch child %d: missing or repeated command ID", index)
		}
		seen[child.ID] = true
	}
	return nil
}

func validateBatchExecution(command Command, event Event) ([]ExecutedTransaction, error) {
	if err := validateBatchCommand(command); err != nil {
		return nil, err
	}
	if event.Type != "batched" || event.ID != command.ID || len(event.Batch) != len(command.Batch) || event.Payment != nil || event.BrokerID != "" || event.Value != "" || event.Liquid != "" || event.Gamma != 0 || event.Reason != "" || event.Deadline != 0 || event.Timestamp != 0 || event.TimeoutTicks != 0 {
		return nil, errors.New("batch executed event does not bind envelope")
	}
	transactions := make([]ExecutedTransaction, len(command.Batch))
	for index, child := range command.Batch {
		transactions[index] = ExecutedTransaction{Command: child, Event: event.Batch[index]}
		if err := validateExecutedTransaction(transactions[index]); err != nil {
			return nil, fmt.Errorf("batch child %d: %w", index, err)
		}
	}
	return transactions, nil
}

// ApplyBatch clones exactly once. Every child executes the same existing state
// transition, including all user/broker/proof authentication and nonce guards.
// Nothing from an invalid later child escapes: only the fully executed state is
// returned for atomic journal persistence. Replaying the identical envelope is
// idempotent; replaying a child in a different envelope is rejected.
func ApplyBatch(cfg Config, state *State, command Command) (*State, Event, error) {
	if err := validateBatchCommand(command); err != nil {
		return nil, Event{}, err
	}
	if cfg.Consensus != "pbft-v3" || cfg.BatchCapacity <= 0 || cfg.BatchCapacity > MaxBatchTransactions || len(command.Batch) > cfg.BatchCapacity {
		return nil, Event{}, errors.New("batching disabled or configured capacity exceeded")
	}
	if state == nil {
		return nil, Event{}, errors.New("missing batch input state")
	}
	if _, ok := cfg.Committees[state.Domain]; !ok {
		return nil, Event{}, errors.New("unknown state domain")
	}
	if previous, ok := state.CommandHashes[command.ID]; ok {
		if previous != CommandHash(command) {
			return nil, Event{}, errors.New("batch ID reused with different content")
		}
		event, found := state.Applied[command.ID]
		if !found {
			return nil, Event{}, errors.New("batch replay missing executed event")
		}
		if _, err := validateBatchExecution(command, event); err != nil {
			return nil, Event{}, err
		}
		next, err := state.clone()
		return next, event, err
	}
	for index, child := range command.Batch {
		if _, found := state.CommandHashes[child.ID]; found {
			return nil, Event{}, fmt.Errorf("batch child %d: command already finalized", index)
		}
	}
	next, err := state.clone()
	if err != nil {
		return nil, Event{}, err
	}
	event := Event{Type: "batched", ID: command.ID, Batch: make([]Event, len(command.Batch))}
	for index, child := range command.Batch {
		executed, err := next.apply(cfg, child)
		if err != nil {
			return nil, Event{}, fmt.Errorf("batch child %d: %w", index, err)
		}
		if err := validateExecutedTransaction(ExecutedTransaction{Command: child, Event: executed}); err != nil {
			return nil, Event{}, fmt.Errorf("batch child %d: %w", index, err)
		}
		next.Applied[child.ID] = executed
		next.CommandHashes[child.ID] = CommandHash(child)
		event.Batch[index] = executed
	}
	next.Applied[command.ID] = event
	next.CommandHashes[command.ID] = CommandHash(command)
	return next, event, nil
}

func newBatchBlockProof(entry Entry, command Command) (*BlockProof, error) {
	transactions, err := validateBatchExecution(command, entry.Event)
	if err != nil {
		return nil, err
	}
	if CommandHash(command) != entry.CommandHash {
		return nil, errors.New("batch command hash differs from parent entry")
	}
	header := BlockHeader{Network: entry.Network, Domain: entry.Domain, Height: entry.Height, Previous: entry.Previous, Timestamp: entry.Timestamp, StateRoot: entry.StateRoot, ConsensusEntryHash: EntryHash(entry)}
	first, err := BuildBlockProof(header, transactions, 0)
	if err != nil {
		return nil, err
	}
	// This transport envelope is not itself a Merkle leaf. Its complete body
	// reconstructs the actual child leaves; child receipts use ordinary paths.
	proof := &BlockProof{Header: first.Header, Transaction: ExecutedTransaction{Command: command, Event: entry.Event}, Path: []MerkleStep{}}
	var independent BlockProof
	if err = copyWire(proof, &independent); err != nil {
		return nil, err
	}
	if err = VerifyBlockProof(entry, &independent); err != nil {
		return nil, err
	}
	return &independent, nil
}

func verifyBatchBlockProof(entry Entry, proof *BlockProof) error {
	if proof.Header.ConsensusEntryHash != EntryHash(entry) || proof.LeafIndex != 0 || len(proof.Path) != 0 {
		return errors.New("batch parent proof has invalid consensus binding or leaf metadata")
	}
	transactions, err := validateBatchExecution(proof.Transaction.Command, proof.Transaction.Event)
	if err != nil {
		return err
	}
	first, err := BuildBlockProof(proof.Header, transactions, 0)
	if err != nil {
		return err
	}
	if BlockHeaderHash(first.Header) != BlockHeaderHash(proof.Header) {
		return errors.New("batch parent body differs from signed Merkle root or count")
	}
	return nil
}

// VerifyPBFTBatchFinality verifies distinct authenticated stage quorums and
// directly binds them to the separately authenticated executed block header.
// This proof is sufficient only together with the executed-header quorum and
// an actual child Merkle inclusion proof in VerifyCertificate.
func VerifyPBFTBatchFinality(cfg Config, finality PBFTBatchFinality, header BlockHeader) error {
	if cfg.Consensus != "pbft-v3" || header.ConsensusEntryHash == "" {
		return errors.New("compact batch finality lacks signed consensus context")
	}
	if err := validateBlockHeader(header); err != nil {
		return err
	}
	vote := finality.PrePrepare
	if err := VerifyPBFTVote(cfg, vote, PBFTPrePrepareStage); err != nil {
		return err
	}
	if vote.Member != PBFTLeader(cfg, vote.Domain, vote.View) || vote.Network != header.Network || vote.Domain != header.Domain || vote.Height != header.Height || vote.Previous != header.Previous || vote.Digest != header.ConsensusEntryHash {
		return errors.New("compact PRE-PREPARE does not bind executed batch header")
	}
	context := PBFTPrePrepare{Vote: vote}
	if err := verifyPBFTQuorum(cfg, context, finality.Prepares, PBFTPrepareStage); err != nil {
		return err
	}
	return verifyPBFTQuorum(cfg, context, finality.Commits, PBFTCommitStage)
}

// NewBatchCertificates derives distinct ordered child receipts from a fully
// authenticated parent. No caller-provided event or body is trusted separately
// from the parent PBFT decision and signed executed header.
func NewBatchCertificates(cfg Config, parent Certificate) ([]Certificate, error) {
	if err := VerifyCertificate(cfg, parent); err != nil {
		return nil, fmt.Errorf("batch parent finality: %w", err)
	}
	if parent.PBFT == nil || parent.BatchPBFT != nil || parent.Block == nil || parent.Block.Transaction.Command.Type != OpBatch {
		return nil, errors.New("full parent batch decision required")
	}
	value := parent.PBFT.Prepared.PrePrepare.Value
	transactions, err := validateBatchExecution(value.Proposal.Command, value.Entry.Event)
	if err != nil {
		return nil, err
	}
	finality := PBFTBatchFinality{PrePrepare: parent.PBFT.Prepared.PrePrepare.Vote, Prepares: parent.PBFT.Prepared.Prepares, Commits: parent.PBFT.Commits}
	levels, err := transactionMerkleLevels(transactions)
	if err != nil {
		return nil, err
	}
	children := make([]Certificate, len(transactions))
	for index, transaction := range transactions {
		proof, err := blockProofFromLevels(parent.Block.Header, transaction, uint64(index), levels)
		if err != nil {
			return nil, err
		}
		entry := parent.Entry
		entry.CommandHash, entry.Event = CommandHash(transaction.Command), transaction.Event
		child := Certificate{Phase: "final", Entry: entry, Block: &proof, Signatures: parent.Signatures, BatchPBFT: &finality}
		if err = copyWire(child, &children[index]); err != nil {
			return nil, err
		}
		if err = VerifyCertificate(cfg, children[index]); err != nil {
			return nil, fmt.Errorf("batch child %d finality: %w", index, err)
		}
	}
	return children, nil
}
