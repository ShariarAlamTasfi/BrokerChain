// Package rfchain implements an independent RF-Chain protocol reference.
// Authenticated PBFT committees finalize linked blocks and inclusion proofs.
package rfchain

type Member struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	URL       string `json:"url"`
}
type Committee struct {
	Members []Member `json:"members"`
}
type Config struct {
	Network           string                       `json:"network"`
	Committees        map[string]Committee         `json:"committees"`
	AccountKeys       map[string]string            `json:"account_keys"`
	Genesis           map[string]map[string]string `json:"genesis"`
	Manager           string                       `json:"manager"`
	TimeoutTicks      uint64                       `json:"timeout_ticks"`
	InitialReputation int64                        `json:"initial_reputation"`
	MaximumReputation int64                        `json:"maximum_reputation"`
	MinimumReputation int64                        `json:"minimum_reputation"`
	Reward            int64                        `json:"reward"`
	Penalty           int64                        `json:"penalty"`
	ClockAccount      string                       `json:"clock_account"`
	Consensus         string                       `json:"consensus,omitempty"`
	BrokerURLs        map[string]string            `json:"broker_urls,omitempty"`
	BatchCapacity     int                          `json:"batch_capacity,omitempty"`
}
type PaymentTerms struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Sender      string `json:"sender"`
	Recipient   string `json:"recipient"`
	Broker      string `json:"broker"`
	Value       string `json:"value"`
	Nonce       uint64 `json:"nonce"`
}
type Attempt struct {
	Recipient string `json:"recipient"`
	Value     string `json:"value"`
}
type Command struct {
	Type            string        `json:"type"`
	ID              string        `json:"id"`
	Actor           string        `json:"actor,omitempty"`
	Signature       string        `json:"signature,omitempty"`
	BrokerSignature string        `json:"broker_signature,omitempty"`
	Payment         *PaymentTerms `json:"payment,omitempty"`
	BrokerID        string        `json:"broker_id,omitempty"`
	Value           string        `json:"value,omitempty"`
	Liquid          string        `json:"liquid,omitempty"`
	Gamma           int64         `json:"gamma_millionths,omitempty"`
	Tick            uint64        `json:"tick,omitempty"`
	Proofs          []Certificate `json:"proofs,omitempty"`
	Attempt         *Attempt      `json:"attempt,omitempty"`
	Batch           []Command     `json:"batch,omitempty"`
}
type Event struct {
	Type         string        `json:"type"`
	ID           string        `json:"id"`
	Payment      *PaymentTerms `json:"payment,omitempty"`
	BrokerID     string        `json:"broker_id,omitempty"`
	Value        string        `json:"value,omitempty"`
	Liquid       string        `json:"liquid,omitempty"`
	Gamma        int64         `json:"gamma_millionths,omitempty"`
	Reason       string        `json:"reason,omitempty"`
	Deadline     uint64        `json:"deadline,omitempty"`
	Timestamp    uint64        `json:"timestamp,omitempty"`
	TimeoutTicks uint64        `json:"timeout_ticks,omitempty"`
	Batch        []Event       `json:"batch,omitempty"`
}
type Entry struct {
	Network     string `json:"network"`
	Domain      string `json:"domain"`
	Height      uint64 `json:"height"`
	Previous    string `json:"previous"`
	CommandHash string `json:"command_hash"`
	StateRoot   string `json:"state_root"`
	Timestamp   uint64 `json:"timestamp"`
	Event       Event  `json:"event"`
}
type Attestation struct {
	Member    string `json:"member"`
	Signature string `json:"signature"`
}
type Certificate struct {
	Phase      string             `json:"phase"`
	Entry      Entry              `json:"entry"`
	Signatures []Attestation      `json:"signatures"`
	Block      *BlockProof        `json:"block,omitempty"`
	PBFT       *PBFTDecision      `json:"pbft,omitempty"`
	BatchPBFT  *PBFTBatchFinality `json:"batch_pbft,omitempty"`
}
type Vote struct {
	Entry       Entry       `json:"entry"`
	Attestation Attestation `json:"attestation"`
	Block       *BlockProof `json:"block,omitempty"`
}
type Proposal struct {
	Height    uint64  `json:"height"`
	Previous  string  `json:"previous"`
	Command   Command `json:"command"`
	Timestamp uint64  `json:"timestamp"`
}
type CommitRequest struct {
	Command     Command       `json:"command"`
	Certificate Certificate   `json:"certificate"`
	Decision    *PBFTDecision `json:"decision,omitempty"`
}
type ReplicaSnapshot struct {
	Domain       string         `json:"domain"`
	Member       string         `json:"member"`
	Height       uint64         `json:"height"`
	Hash         string         `json:"hash"`
	State        *State         `json:"state"`
	Latest       *CommitRequest `json:"latest,omitempty"`
	Prepared     *Proposal      `json:"prepared,omitempty"`
	PreparedVote *Vote          `json:"prepared_vote,omitempty"`
}

const (
	OpBatch        = "batch"
	OpFund         = "fund"
	OpTransfer     = "transfer"
	OpUnavailable  = "unavailable"
	OpRegister     = "register"
	OpReserve      = "reserve"
	OpSourcePay    = "source_pay"
	OpArm          = "arm"
	OpAttempt      = "attempt"
	OpTick         = "tick"
	OpClose        = "close"
	OpFinish       = "finish"
	OpCompensate   = "compensate"
	OpDeliver      = "deliver"
	OpAck          = "ack"
	OpSourceCancel = "source_cancel"
	OpCancel       = "cancel"
)
