package rfchain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/boltdb/bolt"
)

// Replica stores the executed ledger and durable consensus metadata. Production
// configurations use authenticated PBFT; the legacy adapter is test-only.
type Replica struct {
	mu             sync.Mutex
	cfg            Config
	domain, member string
	key            ed25519.PrivateKey
	db             *bolt.DB
	head           durableReplica
	closed         bool
	consensus      *PBFTEngine
	commandHeights map[string]uint64
}

type durableReplica struct {
	Domain       string         `json:"domain"`
	Member       string         `json:"member"`
	ConfigHash   string         `json:"config_hash"`
	Height       uint64         `json:"height"`
	Hash         string         `json:"hash"`
	State        *State         `json:"state"`
	Latest       *CommitRequest `json:"latest,omitempty"`
	Prepared     *Proposal      `json:"prepared,omitempty"`
	PreparedVote *Vote          `json:"prepared_vote,omitempty"`
}

var replicaBucket = []byte("rfchain-replica-v3")
var headKey = []byte("head")
var consensusKey = []byte("pbft")

func consensusConfigHash(cfg Config) string {
	var copyConfig Config
	b, _ := json.Marshal(cfg)
	_ = json.Unmarshal(b, &copyConfig)
	for domain, committee := range copyConfig.Committees {
		for i := range committee.Members {
			committee.Members[i].URL = ""
		}
		copyConfig.Committees[domain] = committee
	}
	return Hash(copyConfig)
}

func decodeStored(raw []byte, value interface{}) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("invalid trailing database JSON")
	}
	return nil
}

func copyWire(value, destination interface{}) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return json.Unmarshal(encoded, destination)
}

func copyVote(vote Vote) Vote {
	var independent Vote
	_ = copyWire(vote, &independent)
	return independent
}

func genesisHash(cfg Config, domain string, state *State) string {
	return Hash(struct{ Network, Domain, StateRoot string }{cfg.Network, domain, state.Root()})
}

// validateStored replays every certified command from genesis. Bolt's page
// integrity alone does not authenticate a ledger, its journal, or its vote lock.
// Restoration is deliberately fail-closed rather than repairing a partial DB.
func (r *Replica) validateStored(bucket *bolt.Bucket) error {
	h := r.head
	if h.Domain != r.domain || h.Member != r.member || h.ConfigHash != consensusConfigHash(r.cfg) || h.State == nil || h.State.Domain != r.domain {
		return errors.New("replica database identity/configuration mismatch")
	}
	state := NewState(r.cfg, r.domain)
	previous := genesisHash(r.cfg, r.domain, state)
	var height uint64
	var latest *CommitRequest
	cursor := bucket.Cursor()
	for key, raw := cursor.First(); key != nil; key, raw = cursor.Next() {
		if bytes.Equal(key, headKey) || bytes.Equal(key, consensusKey) {
			continue
		}
		if raw == nil || !bytes.Equal(key, journalKey(height+1)) {
			return errors.New("replica journal has a gap or unexpected key")
		}
		height++
		request := new(CommitRequest)
		if err := decodeStored(raw, request); err != nil {
			return fmt.Errorf("journal height %d: %w", height, err)
		}
		entry := request.Certificate.Entry
		if err := r.verifyJournalRequest(*request); err != nil {
			return fmt.Errorf("journal height %d certificate: %w", height, err)
		}
		if entry.Domain != r.domain || entry.Height != height || entry.Previous != previous || entry.CommandHash != CommandHash(request.Command) {
			return fmt.Errorf("journal height %d has invalid chain or command binding", height)
		}
		next, event, err := applyCommittedTransition(r.cfg, state, request.Command, entry.Timestamp)
		if err != nil {
			return fmt.Errorf("journal height %d execution: %w", height, err)
		}
		expected := Entry{Network: r.cfg.Network, Domain: r.domain, Height: height, Previous: previous, CommandHash: CommandHash(request.Command), StateRoot: next.Root(), Timestamp: entry.Timestamp, Event: event}
		if EntryHash(expected) != EntryHash(entry) {
			return fmt.Errorf("journal height %d does not match deterministic execution", height)
		}
		state, previous, latest = next, r.entryChainHash(entry, request.Command), request
		r.commandHeights[entry.CommandHash] = height
		if request.Command.Type == OpBatch {
			for _, child := range request.Command.Batch {
				r.commandHeights[CommandHash(child)] = height
			}
		}
	}
	if h.Height != height || h.Hash != previous || h.State.Root() != state.Root() {
		return errors.New("replica head does not match certified journal replay")
	}
	if (h.Latest == nil) != (latest == nil) || (latest != nil && Hash(*h.Latest) != Hash(*latest)) {
		return errors.New("replica latest certificate does not match journal")
	}
	if (h.Prepared == nil) != (h.PreparedVote == nil) {
		return errors.New("incomplete durable prepared voting lock")
	}
	if h.Prepared != nil {
		proposal := *h.Prepared
		if height == ^uint64(0) || proposal.Height != height+1 || proposal.Previous != previous {
			return errors.New("prepared lock has invalid height or chain binding")
		}
		next, event, err := state.Apply(r.cfg, proposal.Command)
		if err != nil {
			return fmt.Errorf("prepared lock execution: %w", err)
		}
		expected := Entry{Network: r.cfg.Network, Domain: r.domain, Height: proposal.Height, Previous: previous, CommandHash: CommandHash(proposal.Command), StateRoot: next.Root(), Timestamp: proposalTime(proposal), Event: event}
		vote := h.PreparedVote
		signature, err := hex.DecodeString(vote.Attestation.Signature)
		if err != nil || vote.Attestation.Member != r.member || EntryHash(vote.Entry) != EntryHash(expected) || !ed25519.Verify(r.key.Public().(ed25519.PublicKey), prepareEntryBytes(vote.Entry), signature) {
			return errors.New("prepared lock contains an invalid vote or transition")
		}
	}
	return nil
}

func NewReplica(cfg Config, domain, member string, key ed25519.PrivateKey, path string) (*Replica, error) {
	// Retain a private immutable configuration; endpoint edits by a coordinator
	// must not alter this member's signing identities or genesis during execution.
	encodedConfig, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var independentConfig Config
	if err = json.Unmarshal(encodedConfig, &independentConfig); err != nil {
		return nil, err
	}
	cfg = independentConfig
	committee, exists := cfg.Committees[domain]
	if !exists || len(committee.Members) < 4 || len(committee.Members)%3 != 1 {
		return nil, errors.New("invalid replica committee")
	}
	if len(key) != ed25519.PrivateKeySize || path == "" {
		return nil, errors.New("invalid replica private key or database path")
	}
	if !bytes.Equal(ed25519.NewKeyFromSeed(key.Seed()), key) {
		return nil, errors.New("replica private key is inconsistent with its seed")
	}
	registered := false
	seen := make(map[string]bool)
	for _, m := range committee.Members {
		if m.ID == "" || seen[m.ID] {
			return nil, errors.New("duplicate or empty member identity")
		}
		seen[m.ID] = true
		pub, err := hex.DecodeString(m.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("invalid registered public key")
		}
		if m.ID == member {
			registered = bytes.Equal(pub, key.Public().(ed25519.PublicKey))
		}
	}
	if !registered {
		return nil, errors.New("private key does not match registered member")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	existing := false
	if info, statErr := os.Stat(path); statErr == nil {
		existing = true
		if info.Size() == 0 {
			return nil, errors.New("existing replica database is empty or truncated")
		}
	} else if !os.IsNotExist(statErr) {
		return nil, statErr
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return nil, err
	}
	r := &Replica{cfg: cfg, domain: domain, member: member, key: append(ed25519.PrivateKey(nil), key...), db: db, commandHeights: map[string]uint64{}}
	err = db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(replicaBucket)
		if existing && bucket == nil {
			return errors.New("replica database bucket is missing")
		}
		if bucket == nil {
			var err error
			bucket, err = tx.CreateBucket(replicaBucket)
			if err != nil {
				return err
			}
		}
		if raw := bucket.Get(headKey); raw != nil {
			if err := decodeStored(raw, &r.head); err != nil {
				return err
			}
			return r.validateStored(bucket)
		}
		if key, _ := bucket.Cursor().First(); key != nil {
			return errors.New("replica head missing from nonempty database")
		}
		state := NewState(cfg, domain)
		r.head = durableReplica{Domain: domain, Member: member, ConfigHash: consensusConfigHash(cfg), State: state}
		r.head.Hash = genesisHash(cfg, domain, state)
		return putHead(bucket, r.head)
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if cfg.Consensus == "pbft-v3" {
		if err := r.startPBFT(); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return r, nil
}

func putHead(bucket *bolt.Bucket, head durableReplica) error {
	b, err := json.Marshal(head)
	if err != nil {
		return err
	}
	return bucket.Put(headKey, b)
}

func journalKey(height uint64) []byte { return []byte(fmt.Sprintf("entry/%020d", height)) }

func (r *Replica) committed(height uint64) (*CommitRequest, error) {
	var result *CommitRequest
	err := r.db.View(func(tx *bolt.Tx) error {
		if raw := tx.Bucket(replicaBucket).Get(journalKey(height)); raw != nil {
			result = new(CommitRequest)
			return decodeStored(raw, result)
		}
		return nil
	})
	return result, err
}

func (r *Replica) Prepare(proposal Proposal) (Vote, error) {
	if r.cfg.Consensus == "pbft-v3" {
		return Vote{}, errors.New("PBFT preprepare required")
	}
	var independent Proposal
	if err := copyWire(proposal, &independent); err != nil {
		return Vote{}, err
	}
	proposal = independent
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Vote{}, errors.New("replica closed")
	}
	if proposal.Height <= r.head.Height {
		committed, err := r.committed(proposal.Height)
		if err != nil {
			return Vote{}, err
		}
		if committed != nil && committed.Certificate.Entry.Previous == proposal.Previous && committed.Certificate.Entry.CommandHash == CommandHash(proposal.Command) {
			entry := committed.Certificate.Entry
			return Vote{Entry: entry, Attestation: SignPrepareEntry(entry, r.member, r.key)}, nil
		}
		return Vote{}, errors.New("proposal conflicts with committed height")
	}
	if proposal.Height != r.head.Height+1 || proposal.Previous != r.head.Hash {
		return Vote{}, errors.New("proposal height or previous hash mismatch")
	}
	if r.head.Prepared != nil {
		if Hash(*r.head.Prepared) != Hash(proposal) {
			return Vote{}, errors.New("conflicting prepared proposal")
		}
		if r.head.PreparedVote == nil {
			return Vote{}, errors.New("corrupt prepared voting lock")
		}
		return copyVote(*r.head.PreparedVote), nil
	}
	next, event, err := r.head.State.Apply(r.cfg, proposal.Command)
	if err != nil {
		return Vote{}, err
	}
	entry := Entry{Network: r.cfg.Network, Domain: r.domain, Height: proposal.Height, Previous: proposal.Previous, CommandHash: CommandHash(proposal.Command), StateRoot: next.Root(), Timestamp: proposalTime(proposal), Event: event}
	vote := Vote{Entry: entry, Attestation: SignPrepareEntry(entry, r.member, r.key)}
	newHead := r.head
	newHead.Prepared = &proposal
	newHead.PreparedVote = &vote
	// Bolt commits and synchronizes the voting lock before a vote is returned.
	if err := r.db.Update(func(tx *bolt.Tx) error { return putHead(tx.Bucket(replicaBucket), newHead) }); err != nil {
		return Vote{}, err
	}
	r.head = newHead
	return copyVote(vote), nil
}

func (r *Replica) Commit(request CommitRequest) error {
	if r.cfg.Consensus == "pbft-v3" {
		return errors.New("PBFT commit quorum required")
	}
	var independent CommitRequest
	if err := copyWire(request, &independent); err != nil {
		return err
	}
	request = independent
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("replica closed")
	}
	cert := request.Certificate
	if err := VerifyPrepareCertificate(r.cfg, cert); err != nil {
		return err
	}
	entry := cert.Entry
	if entry.Domain != r.domain || entry.CommandHash != CommandHash(request.Command) {
		return errors.New("commit domain or command mismatch")
	}
	if entry.Height <= r.head.Height {
		old, err := r.committed(entry.Height)
		if err != nil {
			return err
		}
		if old != nil && EntryHash(old.Certificate.Entry) == EntryHash(entry) && CommandHash(old.Command) == CommandHash(request.Command) {
			return nil
		}
		return errors.New("commit conflicts with historical entry")
	}
	if entry.Height != r.head.Height+1 || entry.Previous != r.head.Hash {
		return errors.New("commit height or previous hash mismatch")
	}
	proposal := Proposal{Height: entry.Height, Previous: entry.Previous, Command: request.Command}
	if r.head.Prepared != nil && Hash(*r.head.Prepared) != Hash(proposal) {
		return errors.New("commit conflicts with durable prepared lock")
	}
	next, event, err := r.head.State.Apply(r.cfg, request.Command)
	if err != nil {
		return err
	}
	expected := Entry{Network: r.cfg.Network, Domain: r.domain, Height: entry.Height, Previous: r.head.Hash, CommandHash: CommandHash(request.Command), StateRoot: next.Root(), Timestamp: entry.Timestamp, Event: event}
	if EntryHash(expected) != EntryHash(entry) {
		return errors.New("certificate event or state root does not match deterministic execution")
	}
	newHead := durableReplica{Domain: r.domain, Member: r.member, ConfigHash: r.head.ConfigHash, Height: entry.Height, Hash: EntryHash(entry), State: next, Latest: &request}
	encoded, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if err := r.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(replicaBucket)
		if err := bucket.Put(journalKey(entry.Height), encoded); err != nil {
			return err
		}
		return putHead(bucket, newHead)
	}); err != nil {
		return err
	}
	r.head = newHead
	return nil
}

// FinalVote attests execution only after the state and journal are durably
// committed. Prepare signatures use a different domain and cannot serve as
// cross-shard receipts. Historical receipts can be recovered after a restart.
func (r *Replica) FinalVote(request CommitRequest) (Vote, error) {
	var independent CommitRequest
	if err := copyWire(request, &independent); err != nil {
		return Vote{}, err
	}
	request = independent
	if err := r.Commit(request); err != nil {
		return Vote{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Vote{}, errors.New("replica closed before final receipt")
	}
	var stored CommitRequest
	err := r.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(replicaBucket)
		if bucket == nil {
			return errors.New("missing durable replica bucket")
		}
		var head durableReplica
		if err := decodeStored(bucket.Get(headKey), &head); err != nil {
			return err
		}
		if head.Domain != r.domain || head.Member != r.member || head.ConfigHash != r.head.ConfigHash || head.Height != r.head.Height || head.Hash != r.head.Hash || head.State == nil || head.State.Root() != r.head.State.Root() {
			return errors.New("durable head does not match committed replica state")
		}
		entry := request.Certificate.Entry
		if head.Height < entry.Height {
			return errors.New("entry has not been durably committed")
		}
		if err := decodeStored(bucket.Get(journalKey(entry.Height)), &stored); err != nil {
			return err
		}
		if err := VerifyPrepareCertificate(r.cfg, stored.Certificate); err != nil {
			return err
		}
		if EntryHash(stored.Certificate.Entry) != EntryHash(entry) || CommandHash(stored.Command) != CommandHash(request.Command) {
			return errors.New("durable receipt command/entry mismatch")
		}
		if head.Height == entry.Height && (head.Hash != EntryHash(entry) || head.State.Root() != entry.StateRoot) {
			return errors.New("durable receipt state mismatch")
		}
		return nil
	})
	if err != nil {
		return Vote{}, err
	}
	entry := stored.Certificate.Entry
	block, err := NewBlockProof(entry, stored.Command)
	if err != nil {
		return Vote{}, err
	}
	return Vote{Entry: entry, Block: block, Attestation: SignBlockHeader(block.Header, r.member, r.key)}, nil
}

func (r *Replica) Snapshot() ReplicaSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	snapshot := ReplicaSnapshot{Domain: r.domain, Member: r.member, Height: r.head.Height, Hash: r.head.Hash, State: r.head.State, Latest: r.head.Latest, Prepared: r.head.Prepared, PreparedVote: r.head.PreparedVote}
	// The caller receives an independent copy and cannot mutate replica state.
	b, _ := json.Marshal(snapshot)
	var copySnapshot ReplicaSnapshot
	_ = json.Unmarshal(b, &copySnapshot)
	return copySnapshot
}

func (r *Replica) Close() error {
	if r.consensus != nil {
		r.consensus.Close()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	return r.db.Close()
}

const replicaBodyLimit = 32 << 20

func decodeRequest(w http.ResponseWriter, request *http.Request, result interface{}) error {
	if request.Method != http.MethodPost {
		return errors.New("POST required")
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, replicaBodyLimit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil {
		return err
	}
	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("exactly one JSON request required")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (r *Replica) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeJSON(w, 405, map[string]string{"error": "GET required"})
			return
		}
		snapshot := r.Snapshot()
		writeJSON(w, 200, map[string]interface{}{"domain": r.domain, "member": r.member, "height": snapshot.Height, "hash": snapshot.Hash})
	})
	mux.HandleFunc("/state", func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			writeJSON(w, 405, map[string]string{"error": "GET required"})
			return
		}
		writeJSON(w, 200, r.Snapshot())
	})
	if r.consensus != nil {
		mux.Handle("/pbft/", r.consensus.Handler())
		return mux
	}
	mux.HandleFunc("/prepare", func(w http.ResponseWriter, request *http.Request) {
		var proposal Proposal
		if err := decodeRequest(w, request, &proposal); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		vote, err := r.Prepare(proposal)
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, vote)
	})
	mux.HandleFunc("/commit", func(w http.ResponseWriter, request *http.Request) {
		var command CommitRequest
		if err := decodeRequest(w, request, &command); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		vote, err := r.FinalVote(command)
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, vote)
	})
	return mux
}

// Client serializes proposals. A valid quorum is finality evidence; all committee
// members must acknowledge publication for a completed experiment operation.
type Client struct {
	mu         sync.Mutex
	cfg        Config
	HTTPClient *http.Client
}

func NewClient(cfg Config) *Client {
	return &Client{cfg: cfg, HTTPClient: &http.Client{Timeout: 10 * time.Second}}
}

func (c *Client) http(ctx context.Context, member Member, endpoint string, input, output interface{}) error {
	if member.URL == "" {
		return fmt.Errorf("member %s has no endpoint", member.ID)
	}
	method := http.MethodGet
	var body io.Reader
	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
		method = http.MethodPost
	}
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(member.URL, "/")+endpoint, body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.HTTPClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return fmt.Errorf("%s %s: HTTP %d %s", member.ID, endpoint, response.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(io.LimitReader(response.Body, replicaBodyLimit)).Decode(output)
}

func (c *Client) Snapshots(ctx context.Context, domain string) ([]ReplicaSnapshot, error) {
	committee, exists := c.cfg.Committees[domain]
	if !exists || len(committee.Members) == 0 {
		return nil, errors.New("unknown committee")
	}
	type result struct {
		snapshot ReplicaSnapshot
		err      error
	}
	results := make([]result, len(committee.Members))
	var wg sync.WaitGroup
	for i, member := range committee.Members {
		wg.Add(1)
		go func(i int, m Member) {
			defer wg.Done()
			err := c.http(ctx, m, "/state", nil, &results[i].snapshot)
			if err == nil && (results[i].snapshot.Domain != domain || results[i].snapshot.Member != m.ID || results[i].snapshot.State == nil) {
				err = errors.New("snapshot identity/state mismatch")
			}
			results[i].err = err
		}(i, member)
	}
	wg.Wait()
	snapshots := []ReplicaSnapshot{}
	errs := []string{}
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, r.err.Error())
		} else {
			snapshots = append(snapshots, r.snapshot)
		}
	}
	if len(errs) > 0 {
		return snapshots, errors.New(strings.Join(errs, "; "))
	}
	return snapshots, nil
}

func (c *Client) prepare(ctx context.Context, domain string, proposal Proposal) (Certificate, error) {
	committee := c.cfg.Committees[domain]
	type result struct {
		vote Vote
		err  error
	}
	results := make([]result, len(committee.Members))
	var wg sync.WaitGroup
	for i, member := range committee.Members {
		wg.Add(1)
		go func(i int, m Member) {
			defer wg.Done()
			err := c.http(ctx, m, "/prepare", proposal, &results[i].vote)
			if err == nil {
				v := results[i].vote
				pub, _ := hex.DecodeString(m.PublicKey)
				sig, _ := hex.DecodeString(v.Attestation.Signature)
				if v.Attestation.Member != m.ID || v.Entry.Network != c.cfg.Network || v.Entry.Domain != domain || v.Entry.Height != proposal.Height || v.Entry.Previous != proposal.Previous || v.Entry.CommandHash != CommandHash(proposal.Command) || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, prepareEntryBytes(v.Entry), sig) {
					err = errors.New("invalid returned vote")
				}
			}
			results[i].err = err
		}(i, member)
	}
	wg.Wait()
	groups := map[string][]Vote{}
	errs := []string{}
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, r.err.Error())
		} else {
			key := EntryHash(r.vote.Entry)
			groups[key] = append(groups[key], r.vote)
		}
	}
	for _, votes := range groups {
		if len(votes) >= Quorum(len(committee.Members)) {
			cert := Certificate{Phase: "prepare", Entry: votes[0].Entry}
			for _, vote := range votes {
				cert.Signatures = append(cert.Signatures, vote.Attestation)
			}
			sort.Slice(cert.Signatures, func(i, j int) bool { return cert.Signatures[i].Member < cert.Signatures[j].Member })
			if err := VerifyPrepareCertificate(c.cfg, cert); err != nil {
				return Certificate{}, err
			}
			return cert, nil
		}
	}
	return Certificate{}, fmt.Errorf("no matching prepare quorum: %s", strings.Join(errs, "; "))
}

func (c *Client) publish(ctx context.Context, domain string, request CommitRequest) (Certificate, error) {
	committee := c.cfg.Committees[domain]
	if request.Certificate.Entry.Domain != domain {
		return Certificate{}, errors.New("publication domain mismatch")
	}
	if err := VerifyPrepareCertificate(c.cfg, request.Certificate); err != nil {
		return Certificate{}, err
	}
	errs := make([]error, len(committee.Members))
	finalVotes := make([]Vote, len(committee.Members))
	var wg sync.WaitGroup
	for i, member := range committee.Members {
		wg.Add(1)
		go func(i int, m Member) {
			defer wg.Done()
			var ack Vote
			err := c.http(ctx, m, "/commit", request, &ack)
			if err == nil {
				pub, _ := hex.DecodeString(m.PublicKey)
				sig, _ := hex.DecodeString(ack.Attestation.Signature)
				if ack.Attestation.Member != m.ID || EntryHash(ack.Entry) != EntryHash(request.Certificate.Entry) || VerifyBlockProof(ack.Entry, ack.Block) != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, blockHeaderBytes(ack.Block.Header), sig) {
					err = errors.New("invalid committed final receipt")
				}
			}
			errs[i] = err
			if err == nil {
				finalVotes[i] = ack
			}
		}(i, member)
	}
	wg.Wait()
	messages := []string{}
	block, err := NewBlockProof(request.Certificate.Entry, request.Command)
	if err != nil {
		return Certificate{}, err
	}
	final := Certificate{Phase: "final", Entry: request.Certificate.Entry, Block: block}
	for i, err := range errs {
		if err != nil {
			messages = append(messages, err.Error())
		} else {
			final.Signatures = append(final.Signatures, finalVotes[i].Attestation)
		}
	}
	sort.Slice(final.Signatures, func(i, j int) bool { return final.Signatures[i].Member < final.Signatures[j].Member })
	if err := VerifyCertificate(c.cfg, final); err != nil {
		return Certificate{}, fmt.Errorf("no quorum of committed final receipts: %w; publication errors: %s", err, strings.Join(messages, "; "))
	}
	if len(messages) > 0 {
		return final, fmt.Errorf("committed finality quorum; incomplete publication (recover before next proposal): %s", strings.Join(messages, "; "))
	}
	return final, nil
}

func (c *Client) Recover(ctx context.Context, domain string) error {
	if c.cfg.Consensus == "pbft-v3" {
		return c.recoverPBFT(ctx, domain)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.recover(ctx, domain)
}

func (c *Client) recover(ctx context.Context, domain string) error {
	snapshots, err := c.Snapshots(ctx, domain)
	if err != nil {
		return err
	}
	if len(snapshots) == 0 {
		return errors.New("no committee snapshots")
	}
	min, max := snapshots[0].Height, snapshots[0].Height
	var highest ReplicaSnapshot
	for _, s := range snapshots {
		if s.Height < min {
			min = s.Height
		}
		if s.Height >= max {
			max = s.Height
			highest = s
		}
	}
	if max-min > 1 {
		return errors.New("recovery gap exceeds serialized all-replica publication model")
	}
	for _, s := range snapshots {
		if s.Height == max && s.Hash != highest.Hash {
			return errors.New("conflicting committed committee heads")
		}
	}
	if min != max {
		if highest.Latest == nil || highest.Latest.Certificate.Entry.Height != max || EntryHash(highest.Latest.Certificate.Entry) != highest.Hash {
			return errors.New("missing recovery certificate")
		}
		if err := VerifyPrepareCertificate(c.cfg, highest.Latest.Certificate); err != nil {
			return err
		}
		_, err := c.publish(ctx, domain, *highest.Latest)
		return err
	}
	var pending *Proposal
	pendingHash := ""
	for _, s := range snapshots {
		if s.Prepared != nil {
			if s.Prepared.Height != max+1 || s.Prepared.Previous != highest.Hash || s.PreparedVote == nil {
				return errors.New("invalid durable prepared snapshot")
			}
			key := Hash(*s.Prepared)
			if pending != nil && key != pendingHash {
				return errors.New("conflicting durable voting locks; coordinator recovery cannot resolve them")
			}
			pending = s.Prepared
			pendingHash = key
		}
	}
	if pending != nil {
		cert, err := c.prepare(ctx, domain, *pending)
		if err != nil {
			return err
		}
		_, err = c.publish(ctx, domain, CommitRequest{Command: pending.Command, Certificate: cert})
		return err
	}
	return nil
}

func (c *Client) Commit(ctx context.Context, domain string, command Command) (Certificate, error) {
	if c.cfg.Consensus == "pbft-v3" {
		return c.commitPBFT(ctx, domain, command)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.recover(ctx, domain); err != nil {
		return Certificate{}, err
	}
	snapshots, err := c.Snapshots(ctx, domain)
	if err != nil {
		return Certificate{}, err
	}
	if len(snapshots) == 0 {
		return Certificate{}, errors.New("no replicas")
	}
	head := snapshots[0]
	for _, s := range snapshots {
		if s.Height != head.Height || s.Hash != head.Hash || s.State.Root() != head.State.Root() {
			return Certificate{}, errors.New("committee state disagreement")
		}
	}
	proposal := Proposal{Height: head.Height + 1, Previous: head.Hash, Command: command}
	cert, err := c.prepare(ctx, domain, proposal)
	if err != nil {
		return Certificate{}, err
	}
	return c.publish(ctx, domain, CommitRequest{Command: command, Certificate: cert})
}
