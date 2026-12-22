package rfchain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func blockKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("rfchain-block-test-" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Execute a real batch before constructing its header. Each proof authenticates
// one distinct command/event in the same finalized state transition block.
func executedBlockFixture(t *testing.T, count int) (Config, map[string]ed25519.PrivateKey, BlockHeader, []ExecutedTransaction) {
	t.Helper()
	keys := map[string]ed25519.PrivateKey{"alice": blockKey("alice")}
	cfg := Config{Network: "merkle-test", Committees: map[string]Committee{}, AccountKeys: map[string]string{}, Genesis: map[string]map[string]string{"TS0": {"alice": "100000", "bob": "0"}}}
	cfg.AccountKeys["alice"] = hex.EncodeToString(keys["alice"].Public().(ed25519.PublicKey))
	cfg.AccountKeys["bob"] = hex.EncodeToString(blockKey("bob").Public().(ed25519.PublicKey))
	committee := Committee{}
	for i := 0; i < 4; i++ {
		id := fmt.Sprintf("TS0-member-%d", i)
		keys[id] = blockKey(id)
		committee.Members = append(committee.Members, Member{ID: id, PublicKey: hex.EncodeToString(keys[id].Public().(ed25519.PublicKey))})
	}
	cfg.Committees["TS0"] = committee
	state := NewState(cfg, "TS0")
	previous := genesisHash(cfg, "TS0", state)
	transactions := []ExecutedTransaction{}
	for i := 0; i < count; i++ {
		payment := &PaymentTerms{ID: fmt.Sprintf("payment-%d", i), Source: "TS0", Destination: "TS0", Sender: "alice", Recipient: "bob", Value: "10", Nonce: uint64(i)}
		command := Command{ID: fmt.Sprintf("command-%d", i), Type: OpTransfer, Actor: "alice", Payment: payment}
		SignCommand(&command, keys["alice"])
		next, event, err := state.Apply(cfg, command)
		if err != nil {
			t.Fatal(err)
		}
		state = next
		transactions = append(transactions, ExecutedTransaction{Command: command, Event: event})
	}
	return cfg, keys, BlockHeader{Network: cfg.Network, Domain: "TS0", Height: 1, Previous: previous, Timestamp: 1760000000000, StateRoot: state.Root()}, transactions
}

func entryForBlock(proof BlockProof) Entry {
	h := proof.Header
	return Entry{Network: h.Network, Domain: h.Domain, Height: h.Height, Previous: h.Previous, Timestamp: h.Timestamp, StateRoot: h.StateRoot, CommandHash: CommandHash(proof.Transaction.Command), Event: proof.Transaction.Event}
}

func copyBlockProof(t *testing.T, proof BlockProof) BlockProof {
	t.Helper()
	b, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	var copyProof BlockProof
	if err = json.Unmarshal(b, &copyProof); err != nil {
		t.Fatal(err)
	}
	return copyProof
}

func TestMerkleBlockInclusionForExecutedBatches(t *testing.T) {
	for _, count := range []int{1, 2, 3, 4, 5, 7, 8, 9, 17, 33} {
		t.Run(fmt.Sprintf("transactions-%d", count), func(t *testing.T) {
			_, _, header, transactions := executedBlockFixture(t, count)
			var root string
			for index := range transactions {
				proof, err := BuildBlockProof(header, transactions, uint64(index))
				if err != nil {
					t.Fatal(err)
				}
				if err = VerifyBlockProof(entryForBlock(proof), &proof); err != nil {
					t.Fatalf("index %d: %v", index, err)
				}
				if proof.Header.TransactionsCount != uint64(count) {
					t.Fatal("block count not derived from body")
				}
				if index == 0 {
					root = proof.Header.TransactionsRoot
				} else if proof.Header.TransactionsRoot != root {
					t.Fatal("proofs from one block disagree on root")
				}
			}
		})
	}
}

func TestMerkleProofRejectsEveryBindingAndPathTamper(t *testing.T) {
	_, _, header, transactions := executedBlockFixture(t, 5)
	proof, err := BuildBlockProof(header, transactions, 4)
	if err != nil {
		t.Fatal(err)
	}
	entry := entryForBlock(proof)
	mutations := map[string]func(*BlockProof){
		"network":             func(p *BlockProof) { p.Header.Network += "x" },
		"domain":              func(p *BlockProof) { p.Header.Domain = "TS1" },
		"height":              func(p *BlockProof) { p.Header.Height++ },
		"previous":            func(p *BlockProof) { p.Header.Previous = Hash("other parent") },
		"timestamp":           func(p *BlockProof) { p.Header.Timestamp++ },
		"state root":          func(p *BlockProof) { p.Header.StateRoot = Hash("other state") },
		"transactions root":   func(p *BlockProof) { p.Header.TransactionsRoot = Hash("other body") },
		"zero count":          func(p *BlockProof) { p.Header.TransactionsCount = 0 },
		"smaller count":       func(p *BlockProof) { p.Header.TransactionsCount = 4 },
		"leaf index":          func(p *BlockProof) { p.LeafIndex = 3 },
		"out of bounds index": func(p *BlockProof) { p.LeafIndex = 5 },
		"command id":          func(p *BlockProof) { p.Transaction.Command.ID += "x" },
		"command operation":   func(p *BlockProof) { p.Transaction.Command.Type = OpSourcePay },
		"command actor":       func(p *BlockProof) { p.Transaction.Command.Actor = "mallory" },
		"command signature":   func(p *BlockProof) { p.Transaction.Command.Signature = strings.Repeat("0", 128) },
		"payment value":       func(p *BlockProof) { p.Transaction.Command.Payment.Value = "11" },
		"payment sender":      func(p *BlockProof) { p.Transaction.Command.Payment.Sender = "mallory" },
		"payment recipient":   func(p *BlockProof) { p.Transaction.Command.Payment.Recipient = "mallory" },
		"payment nonce":       func(p *BlockProof) { p.Transaction.Command.Payment.Nonce++ },
		"payment source":      func(p *BlockProof) { p.Transaction.Command.Payment.Source = "TS1" },
		"payment destination": func(p *BlockProof) { p.Transaction.Command.Payment.Destination = "TS1" },
		"payment broker":      func(p *BlockProof) { p.Transaction.Command.Payment.Broker = "broker" },
		"payment id":          func(p *BlockProof) { p.Transaction.Command.Payment.ID += "x" },
		"event id":            func(p *BlockProof) { p.Transaction.Event.ID += "x" },
		"event type":          func(p *BlockProof) { p.Transaction.Event.Type = "source_paid" },
		"event terms":         func(p *BlockProof) { p.Transaction.Event.Payment.Value = "11" },
		"sibling":             func(p *BlockProof) { p.Path[0].Hash = Hash("other sibling") },
		"uppercase sibling":   func(p *BlockProof) { p.Path[0].Hash = strings.ToUpper(p.Path[0].Hash) },
		"short sibling":       func(p *BlockProof) { p.Path[0].Hash = "00" },
		"direction":           func(p *BlockProof) { p.Path[0].Left = !p.Path[0].Left },
		"truncated path":      func(p *BlockProof) { p.Path = p.Path[:len(p.Path)-1] },
		"extra path":          func(p *BlockProof) { p.Path = append(p.Path, MerkleStep{Hash: Hash("extra")}) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := copyBlockProof(t, proof)
			mutate(&changed)
			if err := VerifyBlockProof(entry, &changed); err == nil {
				t.Fatal("accepted tampered inclusion proof")
			}
		})
	}
	if err = VerifyBlockProof(entry, nil); err == nil {
		t.Fatal("accepted absent block proof")
	}
	changed := copyBlockProof(t, proof)
	changed.Transaction.Command.Payment.Value = "11"
	changed.Transaction.Event.Payment.Value = "11"
	changedEntry := entryForBlock(changed)
	if err = VerifyBlockProof(changedEntry, &changed); err == nil {
		t.Fatal("accepted coherently replaced transaction against old block root")
	}
}

func TestFinalizedBlockHeaderSignaturesBindAllHeaderFields(t *testing.T) {
	cfg, keys, header, transactions := executedBlockFixture(t, 3)
	proof, err := BuildBlockProof(header, transactions, 0)
	if err != nil {
		t.Fatal(err)
	}
	cert := Certificate{Phase: "final", Entry: entryForBlock(proof), Block: &proof}
	for _, member := range cfg.Committees["TS0"].Members[:3] {
		cert.Signatures = append(cert.Signatures, SignBlockHeader(proof.Header, member.ID, keys[member.ID]))
	}
	if err = verifyAttestations(cfg, cert, blockHeaderBytes(proof.Header)); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*BlockHeader){
		"network":            func(h *BlockHeader) { h.Network += "x" },
		"domain":             func(h *BlockHeader) { h.Domain = "TS1" },
		"height":             func(h *BlockHeader) { h.Height++ },
		"previous":           func(h *BlockHeader) { h.Previous = Hash("other previous") },
		"timestamp":          func(h *BlockHeader) { h.Timestamp++ },
		"state root":         func(h *BlockHeader) { h.StateRoot = Hash("other state") },
		"transactions root":  func(h *BlockHeader) { h.TransactionsRoot = Hash("other transactions") },
		"transactions count": func(h *BlockHeader) { h.TransactionsCount++ },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			header := proof.Header
			mutate(&header)
			if err := verifyAttestations(cfg, cert, blockHeaderBytes(header)); err == nil {
				t.Fatal("accepted changed finalized header")
			}
		})
	}
	bad := cert
	bad.Signatures = append([]Attestation(nil), cert.Signatures...)
	bad.Signatures[0] = SignBlockHeader(proof.Header, "outsider", blockKey("outsider"))
	if err = verifyAttestations(cfg, bad, blockHeaderBytes(proof.Header)); err == nil {
		t.Fatal("accepted unregistered header signer")
	}
	bad.Signatures[0] = bad.Signatures[1]
	if err = verifyAttestations(cfg, bad, blockHeaderBytes(proof.Header)); err == nil {
		t.Fatal("accepted duplicate header signer")
	}
	bad.Signatures = cert.Signatures[:2]
	if err = verifyAttestations(cfg, bad, blockHeaderBytes(proof.Header)); err == nil {
		t.Fatal("accepted insufficient finalized header quorum")
	}
	bad.Signatures = []Attestation{}
	for _, member := range cfg.Committees["TS0"].Members[:3] {
		bad.Signatures = append(bad.Signatures, SignPrepareEntry(cert.Entry, member.ID, keys[member.ID]))
	}
	if err = verifyAttestations(cfg, bad, blockHeaderBytes(proof.Header)); err == nil {
		t.Fatal("prepare votes authenticated a finalized block")
	}
}

func TestMerkleLeafInternalNodeAndHeaderHashesAreSeparated(t *testing.T) {
	_, _, header, transactions := executedBlockFixture(t, 2)
	proof, err := BuildBlockProof(header, transactions, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf := transactionLeaf(transactions[0])
	parent, err := merkleParent(leaf, leaf)
	if err != nil {
		t.Fatal(err)
	}
	if leaf == parent || leaf == BlockHeaderHash(proof.Header) || parent == BlockHeaderHash(proof.Header) {
		t.Fatal("Merkle hash domains collide")
	}
	if _, err = merkleParent("00", leaf); err == nil {
		t.Fatal("accepted malformed internal node input")
	}
}

func TestBlockBuilderRejectsInvalidHeadersAndExecutedTransactions(t *testing.T) {
	_, _, header, transactions := executedBlockFixture(t, 1)
	if _, err := BuildBlockProof(header, nil, 0); err == nil {
		t.Fatal("accepted empty block")
	}
	if _, err := BuildBlockProof(header, transactions, 1); err == nil {
		t.Fatal("accepted index beyond block body")
	}
	mutations := map[string]func(*BlockHeader){
		"empty network":      func(h *BlockHeader) { h.Network = "" },
		"empty domain":       func(h *BlockHeader) { h.Domain = "" },
		"zero height":        func(h *BlockHeader) { h.Height = 0 },
		"zero timestamp":     func(h *BlockHeader) { h.Timestamp = 0 },
		"empty previous":     func(h *BlockHeader) { h.Previous = "" },
		"uppercase previous": func(h *BlockHeader) { h.Previous = strings.ToUpper(h.Previous) },
		"invalid state root": func(h *BlockHeader) { h.StateRoot = "not-a-hash" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := header
			mutate(&changed)
			if _, err := BuildBlockProof(changed, transactions, 0); err == nil {
				t.Fatal("accepted invalid block header")
			}
		})
	}
	proof, err := BuildBlockProof(header, transactions, 0)
	if err != nil {
		t.Fatal(err)
	}
	changed := copyBlockProof(t, proof)
	changed.Transaction.Event.Type = "paid"
	if _, err = BuildBlockProof(header, []ExecutedTransaction{changed.Transaction}, 0); err == nil {
		t.Fatal("accepted event from another command operation")
	}
	changed = copyBlockProof(t, proof)
	changed.Transaction.Event.Payment.Value = "11"
	if _, err = BuildBlockProof(header, []ExecutedTransaction{changed.Transaction}, 0); err == nil {
		t.Fatal("accepted executed terms different from submitted terms")
	}
	entry := entryForBlock(proof)
	entry.CommandHash = Hash("another command")
	if _, err = NewBlockProof(entry, transactions[0].Command); err == nil {
		t.Fatal("accepted entry binding another command")
	}
}

func TestBlockProofOwnsCommandAndEventData(t *testing.T) {
	_, _, header, transactions := executedBlockFixture(t, 1)
	proof, err := BuildBlockProof(header, transactions, 0)
	if err != nil {
		t.Fatal(err)
	}
	entry := entryForBlock(proof)
	transactions[0].Command.Payment.Value = "999"
	transactions[0].Event.Payment.Recipient = "mallory"
	if err = VerifyBlockProof(entry, &proof); err != nil {
		t.Fatal("caller mutated owned inclusion proof", err)
	}
}

func TestIncludedBrokerAttemptAndFundingCannotContradictEvent(t *testing.T) {
	for _, test := range []struct {
		name    string
		command Command
		event   Event
	}{
		{"wrong successful receiver", Command{ID: "cmd", Type: OpAttempt, Payment: terms("pay", "10", 0), Attempt: &Attempt{Recipient: "mallory", Value: "10"}}, Event{Type: "paid", ID: "pay", Payment: terms("pay", "10", 0)}},
		{"wrong successful value", Command{ID: "cmd", Type: OpAttempt, Payment: terms("pay", "10", 0), Attempt: &Attempt{Recipient: "bob", Value: "9"}}, Event{Type: "paid", ID: "pay", Payment: terms("pay", "10", 0)}},
		{"false wrong receiver", Command{ID: "cmd", Type: OpAttempt, Payment: terms("pay", "10", 0), Attempt: &Attempt{Recipient: "bob", Value: "10"}}, Event{Type: "closed", ID: "pay", Payment: terms("pay", "10", 0), Reason: "wrong_receiver"}},
		{"false wrong value", Command{ID: "cmd", Type: OpAttempt, Payment: terms("pay", "10", 0), Attempt: &Attempt{Recipient: "bob", Value: "10"}}, Event{Type: "closed", ID: "pay", Payment: terms("pay", "10", 0), Reason: "wrong_value"}},
		{"wrong funding amount", Command{ID: "fund", Type: OpFund, BrokerID: "broker", Liquid: "200", Value: "100"}, Event{ID: "fund", Type: "funded", BrokerID: "broker", Liquid: "200", Value: "101"}},
		{"unbound registration", Command{ID: "register", Type: OpRegister, BrokerID: "broker"}, Event{ID: "fund", Type: "registered", BrokerID: "broker", Liquid: "200", Value: "100"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateExecutedTransaction(ExecutedTransaction{Command: test.command, Event: test.event}); err == nil {
				t.Fatal("accepted command/event contradiction")
			}
		})
	}
}
