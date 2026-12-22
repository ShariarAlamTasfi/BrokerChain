package rfchain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// BlockHeader is the immutable, quorum-finalized shard block. TransactionsRoot
// commits to both the exact submitted commands and their executed events.
// Timestamp is the consensus proposal time in Unix milliseconds.
type BlockHeader struct {
	Network            string `json:"network"`
	Domain             string `json:"domain"`
	Height             uint64 `json:"height"`
	Previous           string `json:"previous"`
	Timestamp          uint64 `json:"timestamp"`
	StateRoot          string `json:"state_root"`
	TransactionsRoot   string `json:"transactions_root"`
	TransactionsCount  uint64 `json:"transactions_count"`
	ConsensusEntryHash string `json:"consensus_entry_hash,omitempty"`
}

type ExecutedTransaction struct {
	Command Command `json:"command"`
	Event   Event   `json:"event"`
}

// Left indicates that the sibling precedes the current subtree. It is checked
// against LeafIndex at every level instead of being trusted as proof metadata.
type MerkleStep struct {
	Hash string `json:"hash"`
	Left bool   `json:"left"`
}

type BlockProof struct {
	Header      BlockHeader         `json:"header"`
	Transaction ExecutedTransaction `json:"transaction"`
	LeafIndex   uint64              `json:"leaf_index"`
	Path        []MerkleStep        `json:"path"`
}

func blockHeaderBytes(header BlockHeader) []byte {
	b, _ := json.Marshal(header)
	return append([]byte("rfchain-block-finality-v3:"), b...)
}

func BlockHeaderHash(header BlockHeader) string {
	b, _ := json.Marshal(header)
	payload := append([]byte{2}, []byte("rfchain-block-header-v3:")...)
	payload = append(payload, b...)
	h := sha256.Sum256(payload)
	return hex.EncodeToString(h[:])
}

func transactionLeaf(transaction ExecutedTransaction) string {
	b, _ := json.Marshal(transaction)
	payload := append([]byte{0}, []byte("rfchain-transaction-v3:")...)
	payload = append(payload, b...)
	h := sha256.Sum256(payload)
	return hex.EncodeToString(h[:])
}

func canonicalHash(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == value
}

func merkleParent(left, right string) (string, error) {
	if !canonicalHash(left) || !canonicalHash(right) {
		return "", errors.New("noncanonical Merkle child hash")
	}
	l, _ := hex.DecodeString(left)
	r, _ := hex.DecodeString(right)
	payload := make([]byte, 1, 1+2*sha256.Size)
	payload[0] = 1
	payload = append(payload, l...)
	payload = append(payload, r...)
	h := sha256.Sum256(payload)
	return hex.EncodeToString(h[:]), nil
}

func validateBlockHeader(header BlockHeader) error {
	if header.Network == "" || header.Domain == "" || header.Height == 0 || header.Timestamp == 0 || header.TransactionsCount == 0 {
		return errors.New("invalid block context")
	}
	if !canonicalHash(header.Previous) || !canonicalHash(header.StateRoot) || !canonicalHash(header.TransactionsRoot) {
		return errors.New("noncanonical block hash")
	}
	if header.ConsensusEntryHash != "" && !canonicalHash(header.ConsensusEntryHash) {
		return errors.New("noncanonical consensus entry hash")
	}
	return nil
}

// BuildBlockProof constructs an inclusion proof for an actual block body. Odd
// levels duplicate the last leaf. Root and count are derived from the body, not
// supplied by the caller. The returned transaction owns independent wire data.
func BuildBlockProof(header BlockHeader, transactions []ExecutedTransaction, index uint64) (BlockProof, error) {
	if len(transactions) == 0 || index >= uint64(len(transactions)) {
		return BlockProof{}, errors.New("empty block or transaction index outside block")
	}
	level := make([]string, len(transactions))
	for i, transaction := range transactions {
		if err := validateExecutedTransaction(transaction); err != nil {
			return BlockProof{}, fmt.Errorf("block transaction %d: %w", i, err)
		}
		level[i] = transactionLeaf(transaction)
	}
	proof := BlockProof{Header: header, LeafIndex: index, Path: []MerkleStep{}}
	encoded, err := json.Marshal(transactions[index])
	if err != nil {
		return BlockProof{}, err
	}
	if err = json.Unmarshal(encoded, &proof.Transaction); err != nil {
		return BlockProof{}, err
	}
	position := index
	for len(level) > 1 {
		sibling := position ^ 1
		if sibling >= uint64(len(level)) {
			sibling = position
		}
		proof.Path = append(proof.Path, MerkleStep{Hash: level[sibling], Left: position%2 == 1})
		next := make([]string, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			right := i + 1
			if right == len(level) {
				right = i
			}
			parent, err := merkleParent(level[i], level[right])
			if err != nil {
				return BlockProof{}, err
			}
			next = append(next, parent)
		}
		position /= 2
		level = next
	}
	proof.Header.TransactionsRoot = level[0]
	proof.Header.TransactionsCount = uint64(len(transactions))
	if err = validateBlockHeader(proof.Header); err != nil {
		return BlockProof{}, err
	}
	return proof, nil
}

// transactionMerkleLevels hashes each leaf once for callers deriving many
// receipts from one block. Rebuilding the whole body for every selected index
// would make a capacity-2000 block require four million leaf serializations.
func transactionMerkleLevels(transactions []ExecutedTransaction) ([][]string, error) {
	if len(transactions) == 0 {
		return nil, errors.New("empty block body")
	}
	leaves := make([]string, len(transactions))
	for index, transaction := range transactions {
		if err := validateExecutedTransaction(transaction); err != nil {
			return nil, fmt.Errorf("block transaction %d: %w", index, err)
		}
		leaves[index] = transactionLeaf(transaction)
	}
	levels := [][]string{leaves}
	for len(levels[len(levels)-1]) > 1 {
		previous := levels[len(levels)-1]
		next := make([]string, 0, (len(previous)+1)/2)
		for index := 0; index < len(previous); index += 2 {
			right := index + 1
			if right == len(previous) {
				right = index
			}
			parent, err := merkleParent(previous[index], previous[right])
			if err != nil {
				return nil, err
			}
			next = append(next, parent)
		}
		levels = append(levels, next)
	}
	return levels, nil
}

func blockProofFromLevels(header BlockHeader, transaction ExecutedTransaction, index uint64, levels [][]string) (BlockProof, error) {
	if len(levels) == 0 || index >= uint64(len(levels[0])) {
		return BlockProof{}, errors.New("invalid shared Merkle levels or index")
	}
	header.TransactionsRoot = levels[len(levels)-1][0]
	header.TransactionsCount = uint64(len(levels[0]))
	if err := validateBlockHeader(header); err != nil {
		return BlockProof{}, err
	}
	proof := BlockProof{Header: header, LeafIndex: index, Path: []MerkleStep{}}
	if err := copyWire(transaction, &proof.Transaction); err != nil {
		return BlockProof{}, err
	}
	position := index
	for _, level := range levels[:len(levels)-1] {
		sibling := position ^ 1
		if sibling >= uint64(len(level)) {
			sibling = position
		}
		proof.Path = append(proof.Path, MerkleStep{Hash: level[sibling], Left: position%2 == 1})
		position /= 2
	}
	return proof, nil
}

func NewBlockProof(entry Entry, command Command) (*BlockProof, error) {
	if command.Type == OpBatch {
		return newBatchBlockProof(entry, command)
	}
	header := BlockHeader{Network: entry.Network, Domain: entry.Domain, Height: entry.Height, Previous: entry.Previous, Timestamp: entry.Timestamp, StateRoot: entry.StateRoot}
	proof, err := BuildBlockProof(header, []ExecutedTransaction{{Command: command, Event: entry.Event}}, 0)
	if err != nil {
		return nil, err
	}
	if err = VerifyBlockProof(entry, &proof); err != nil {
		return nil, err
	}
	return &proof, nil
}

// VerifyBlockProof authenticates inclusion and all fields consumed by the
// cross-shard state machine. Quorum authentication of Header belongs to
// VerifyCertificate; Merkle inclusion alone is never finality.
func VerifyBlockProof(entry Entry, proof *BlockProof) error {
	if proof == nil {
		return errors.New("missing finalized block proof")
	}
	header := proof.Header
	if err := validateBlockHeader(header); err != nil {
		return err
	}
	if header.Network != entry.Network || header.Domain != entry.Domain || header.Height != entry.Height || header.Previous != entry.Previous || header.Timestamp != entry.Timestamp || header.StateRoot != entry.StateRoot {
		return errors.New("block header does not bind executed entry")
	}
	if CommandHash(proof.Transaction.Command) != entry.CommandHash || Hash(proof.Transaction.Event) != Hash(entry.Event) {
		return errors.New("block transaction does not bind command and event")
	}
	if proof.Transaction.Command.Type == OpBatch {
		return verifyBatchBlockProof(entry, proof)
	}
	if err := validateExecutedTransaction(proof.Transaction); err != nil {
		return err
	}
	if proof.LeafIndex >= header.TransactionsCount {
		return errors.New("Merkle leaf index outside signed block")
	}
	value := transactionLeaf(proof.Transaction)
	position, count := proof.LeafIndex, header.TransactionsCount
	pathIndex := 0
	for count > 1 {
		if pathIndex >= len(proof.Path) {
			return errors.New("truncated Merkle path")
		}
		step := proof.Path[pathIndex]
		if !canonicalHash(step.Hash) || step.Left != (position%2 == 1) {
			return errors.New("invalid Merkle sibling or direction")
		}
		// The final child of an odd level has no distinct sibling. Requiring
		// exact duplication avoids accepting a fictitious extra transaction.
		if position == count-1 && count%2 == 1 && step.Hash != value {
			return errors.New("invalid odd Merkle leaf duplication")
		}
		var err error
		if step.Left {
			value, err = merkleParent(step.Hash, value)
		} else {
			value, err = merkleParent(value, step.Hash)
		}
		if err != nil {
			return err
		}
		position /= 2
		count = count/2 + count%2
		pathIndex++
	}
	if pathIndex != len(proof.Path) {
		return errors.New("extra Merkle path steps")
	}
	if value != header.TransactionsRoot {
		return errors.New("Merkle inclusion root mismatch")
	}
	return nil
}

func validateExecutedTransaction(transaction ExecutedTransaction) error {
	c, e := transaction.Command, transaction.Event
	if c.Type == OpBatch || len(c.Batch) != 0 || len(e.Batch) != 0 {
		return errors.New("block leaves must be individual commands and events")
	}
	if c.ID == "" || e.ID == "" {
		return errors.New("missing command or executed event ID")
	}
	allowed := map[string][]string{
		OpFund: {"funded"}, OpRegister: {"registered"}, OpTransfer: {"transferred"},
		OpUnavailable: {"unavailable"}, OpReserve: {"reserved"},
		OpSourcePay: {"source_paid"}, OpSourceCancel: {"source_cancelled"},
		OpArm: {"armed"}, OpAttempt: {"paid", "closed"}, OpTick: {"ticked"},
		OpClose: {"closed"}, OpFinish: {"finished"}, OpCompensate: {"compensation_authorized"},
		OpDeliver: {"compensated"}, OpAck: {"acked"}, OpCancel: {"cancelled"},
	}
	found := false
	for _, kind := range allowed[c.Type] {
		found = found || kind == e.Type
	}
	if !found {
		return errors.New("executed event does not match command operation")
	}
	if c.Type == OpFund || c.Type == OpRegister || c.Type == OpTick {
		if c.Payment != nil || e.Payment != nil {
			return errors.New("nonpayment command carries payment terms")
		}
		if c.Type == OpTick {
			if e.ID != c.ID || e.BrokerID != "" || e.Value != "" || e.Liquid != "" || e.Gamma != 0 || e.Reason != "" || e.Deadline != 0 {
				return errors.New("tick event binding mismatch")
			}
			return nil
		}
		if e.BrokerID != c.BrokerID || c.BrokerID == "" || e.Reason != "" || e.Deadline != 0 {
			return errors.New("funding broker binding mismatch")
		}
		if _, err := positive(e.Value); err != nil {
			return err
		}
		if _, err := positive(e.Liquid); err != nil {
			return err
		}
		if c.Type == OpFund {
			if e.ID != c.ID || e.Liquid != c.Liquid || e.Gamma != c.Gamma || (c.Value != "" && e.Value != c.Value) {
				return errors.New("funding command/event mismatch")
			}
			return nil
		}
		var funding *Event
		for _, parent := range c.Proofs {
			p := parent.Entry.Event
			if p.Type == "funded" && p.BrokerID == c.BrokerID {
				if funding != nil {
					return errors.New("ambiguous registered funding")
				}
				funding = &p
			}
		}
		if funding == nil || funding.ID != e.ID || funding.Value != e.Value || funding.Liquid != e.Liquid || funding.Gamma != e.Gamma {
			return errors.New("registration does not bind funding transaction")
		}
		return nil
	}
	if c.Payment == nil || e.Payment == nil || *c.Payment != *e.Payment || e.ID != c.Payment.ID || e.BrokerID != "" || e.Liquid != "" || e.Gamma != 0 {
		return errors.New("command/event payment binding mismatch")
	}
	if _, err := positive(c.Payment.Value); err != nil {
		return err
	}
	if c.Type == OpCompensate || c.Type == OpDeliver {
		if e.Value != c.Payment.Value {
			return errors.New("compensation value binding mismatch")
		}
	} else if e.Value != "" {
		return errors.New("unexpected event value")
	}
	if e.Type == "closed" || c.Type == OpCompensate || c.Type == OpDeliver {
		if e.Reason != "timeout" && e.Reason != "wrong_receiver" && e.Reason != "wrong_value" && e.Reason != "insufficient_liquidity" {
			return errors.New("unknown executed failure reason")
		}
	} else if e.Reason != "" {
		return errors.New("unexpected executed failure reason")
	}
	if c.Type == OpAttempt {
		if c.Attempt == nil {
			return errors.New("missing included broker attempt")
		}
		if e.Type == "paid" && (c.Attempt.Recipient != c.Payment.Recipient || c.Attempt.Value != c.Payment.Value) {
			return errors.New("paid event does not bind intended broker attempt")
		}
		if e.Reason == "wrong_receiver" && c.Attempt.Recipient == c.Payment.Recipient {
			return errors.New("wrong receiver event contradicts included attempt")
		}
		if e.Reason == "wrong_value" && (c.Attempt.Recipient != c.Payment.Recipient || c.Attempt.Value == c.Payment.Value) {
			return errors.New("wrong value event contradicts included attempt")
		}
	}
	return nil
}
