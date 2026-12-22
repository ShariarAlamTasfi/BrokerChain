package rfchain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

func Hash(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func CommandHash(c Command) string { return Hash(c) }
func EntryHash(e Entry) string     { return Hash(e) }
func (s *State) Root() string      { return Hash(s) }
func commandBytes(c Command) []byte {
	c.Signature = ""
	c.BrokerSignature = ""
	b, _ := json.Marshal(c)
	return append([]byte("rfchain-command-v1:"), b...)
}
func SignCommand(c *Command, key ed25519.PrivateKey) {
	c.Signature = hex.EncodeToString(ed25519.Sign(key, commandBytes(*c)))
}
func brokerCommandBytes(c Command) []byte {
	c.BrokerSignature = ""
	b, _ := json.Marshal(c)
	return append([]byte("rfchain-broker-leg-v3:"), b...)
}
func SignBrokerCommand(c *Command, key ed25519.PrivateKey) {
	c.BrokerSignature = hex.EncodeToString(ed25519.Sign(key, brokerCommandBytes(*c)))
}
func VerifyBrokerActor(cfg Config, c Command, expected string) error {
	pub, err := hex.DecodeString(cfg.AccountKeys[expected])
	if expected == "" || err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("unknown source broker")
	}
	sig, err := hex.DecodeString(c.BrokerSignature)
	if err != nil || !ed25519.Verify(pub, brokerCommandBytes(c), sig) {
		return errors.New("invalid source broker signature")
	}
	return nil
}
func VerifyActor(cfg Config, c Command, expected string) error {
	if expected == "" || c.Actor != expected {
		return errors.New("actor mismatch")
	}
	pub, err := hex.DecodeString(cfg.AccountKeys[expected])
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("unknown actor")
	}
	sig, err := hex.DecodeString(c.Signature)
	if err != nil || !ed25519.Verify(pub, commandBytes(c), sig) {
		return errors.New("invalid actor signature")
	}
	return nil
}
func entryBytes(e Entry) []byte {
	b, _ := json.Marshal(e)
	return append([]byte("rfchain-finality-v2:"), b...)
}
func prepareEntryBytes(e Entry) []byte {
	b, _ := json.Marshal(e)
	return append([]byte("rfchain-prepare-v2:"), b...)
}
func SignEntry(e Entry, member string, key ed25519.PrivateKey) Attestation {
	return Attestation{Member: member, Signature: hex.EncodeToString(ed25519.Sign(key, entryBytes(e)))}
}
func SignBlockHeader(h BlockHeader, member string, key ed25519.PrivateKey) Attestation {
	return Attestation{Member: member, Signature: hex.EncodeToString(ed25519.Sign(key, blockHeaderBytes(h)))}
}
func SignPrepareEntry(e Entry, member string, key ed25519.PrivateKey) Attestation {
	return Attestation{Member: member, Signature: hex.EncodeToString(ed25519.Sign(key, prepareEntryBytes(e)))}
}
func Quorum(n int) int { return n - (n-1)/3 }
func VerifyCertificate(cfg Config, c Certificate) error {
	if c.Phase != "final" {
		return errors.New("executed finality certificate required")
	}
	if err := VerifyBlockProof(c.Entry, c.Block); err != nil {
		return err
	}
	if c.Block.Header.ConsensusEntryHash != "" && (cfg.BatchCapacity <= 0 || cfg.BatchCapacity > MaxBatchTransactions || c.Block.Header.TransactionsCount > uint64(cfg.BatchCapacity)) {
		return errors.New("batch certificate exceeds configured capacity")
	}
	if c.PBFT != nil && c.BatchPBFT != nil {
		return errors.New("ambiguous PBFT finality evidence")
	}
	if c.BatchPBFT != nil {
		if cfg.Consensus != "pbft-v3" || c.Block.Transaction.Command.Type == OpBatch {
			return errors.New("compact PBFT evidence requires a batched child receipt")
		}
		if err := VerifyPBFTBatchFinality(cfg, *c.BatchPBFT, c.Block.Header); err != nil {
			return err
		}
	} else {
		if c.Block.Header.ConsensusEntryHash != "" && c.Block.Transaction.Command.Type != OpBatch {
			return errors.New("batched child receipt requires compact PBFT evidence")
		}
		if cfg.Consensus == "pbft-v3" {
			if c.PBFT == nil {
				return errors.New("PBFT commit decision required")
			}
			if err := VerifyPBFTDecision(cfg, *c.PBFT); err != nil {
				return err
			}
			value := c.PBFT.Prepared.PrePrepare.Value
			if EntryHash(value.Entry) != EntryHash(c.Entry) || CommandHash(value.Proposal.Command) != c.Entry.CommandHash {
				return errors.New("PBFT decision/block mismatch")
			}
		}
	}
	return verifyAttestations(cfg, c, blockHeaderBytes(c.Block.Header))
}
func VerifyPrepareCertificate(cfg Config, c Certificate) error {
	if c.Phase != "prepare" {
		return errors.New("prepare certificate required")
	}
	return verifyAttestations(cfg, c, prepareEntryBytes(c.Entry))
}
func verifyAttestations(cfg Config, c Certificate, message []byte) error {
	if c.Entry.Network != cfg.Network || c.Entry.Height == 0 || c.Entry.CommandHash == "" || c.Entry.StateRoot == "" {
		return errors.New("invalid certificate context")
	}
	committee, ok := cfg.Committees[c.Entry.Domain]
	if !ok || len(committee.Members) < 4 || len(committee.Members)%3 != 1 {
		return errors.New("unknown or invalid committee")
	}
	keys := map[string]string{}
	publicKeys := map[string]bool{}
	for _, m := range committee.Members {
		if _, exists := keys[m.ID]; exists || m.ID == "" {
			return errors.New("duplicate or empty committee member")
		}
		pub, err := hex.DecodeString(m.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("invalid committee public key")
		}
		canonical := hex.EncodeToString(pub)
		if publicKeys[canonical] {
			return errors.New("committee identities share a public key")
		}
		publicKeys[canonical] = true
		keys[m.ID] = canonical
	}
	seen := map[string]bool{}
	for _, a := range c.Signatures {
		if seen[a.Member] {
			return errors.New("repeated certificate signer")
		}
		seen[a.Member] = true
		pub, err := hex.DecodeString(keys[a.Member])
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("unregistered certificate signer")
		}
		sig, err := hex.DecodeString(a.Signature)
		if err != nil || !ed25519.Verify(pub, message, sig) {
			return fmt.Errorf("invalid finality signature from %s", a.Member)
		}
	}
	if len(seen) < Quorum(len(committee.Members)) {
		return errors.New("insufficient certificate quorum")
	}
	return nil
}
