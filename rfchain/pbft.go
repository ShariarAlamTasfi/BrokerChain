package rfchain

// Authenticated single-slot PBFT. Clients submit commands; replicas independently
// exchange PRE-PREPARE, PREPARE, COMMIT and certified view changes. A prepared
// quorum cannot execute a command without a separate commit quorum.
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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PBFTPrePrepareStage = "preprepare"
	PBFTPrepareStage    = "prepare"
	PBFTCommitStage     = "commit"
)

type PBFTValue struct {
	Proposal Proposal `json:"proposal"`
	Entry    Entry    `json:"entry"`
}
type PBFTVote struct {
	Network   string `json:"network"`
	Domain    string `json:"domain"`
	View      uint64 `json:"view"`
	Height    uint64 `json:"height"`
	Previous  string `json:"previous"`
	Digest    string `json:"digest"`
	Stage     string `json:"stage"`
	Member    string `json:"member"`
	Signature string `json:"signature"`
}
type PBFTPrePrepare struct {
	Vote  PBFTVote  `json:"vote"`
	Value PBFTValue `json:"value"`
}
type PBFTPrepared struct {
	PrePrepare PBFTPrePrepare `json:"preprepare"`
	Prepares   []PBFTVote     `json:"prepares"`
}
type PBFTDecision struct {
	Prepared PBFTPrepared `json:"prepared"`
	Commits  []PBFTVote   `json:"commits"`
}
type PBFTViewChange struct {
	Network   string        `json:"network"`
	Domain    string        `json:"domain"`
	View      uint64        `json:"view"`
	Height    uint64        `json:"height"`
	Previous  string        `json:"previous"`
	Member    string        `json:"member"`
	Prepared  *PBFTPrepared `json:"prepared,omitempty"`
	Signature string        `json:"signature"`
}
type PBFTNewView struct {
	Network   string           `json:"network"`
	Domain    string           `json:"domain"`
	View      uint64           `json:"view"`
	Height    uint64           `json:"height"`
	Previous  string           `json:"previous"`
	Member    string           `json:"member"`
	Changes   []PBFTViewChange `json:"changes"`
	Value     *PBFTValue       `json:"value,omitempty"`
	Signature string           `json:"signature"`
}
type PBFTEnvelope struct {
	Request    *Command        `json:"request,omitempty"`
	PrePrepare *PBFTPrePrepare `json:"preprepare,omitempty"`
	Prepare    *PBFTVote       `json:"prepare,omitempty"`
	Commit     *PBFTVote       `json:"commit,omitempty"`
	ViewChange *PBFTViewChange `json:"view_change,omitempty"`
	NewView    *PBFTNewView    `json:"new_view,omitempty"`
	Decision   *PBFTDecision   `json:"decision,omitempty"`
}
type PBFTRound struct {
	PrePrepare *PBFTPrePrepare `json:"preprepare,omitempty"`
	Prepares   []PBFTVote      `json:"prepares,omitempty"`
	Commits    []PBFTVote      `json:"commits,omitempty"`
	OwnPrepare *PBFTVote       `json:"own_prepare,omitempty"`
	OwnCommit  *PBFTVote       `json:"own_commit,omitempty"`
}

// Persisted before emitting safety votes. Prepared survives an abandoned view;
// LastDecision bridges crashes between consensus and atomic ledger execution.
type PBFTPersistent struct {
	Version      int              `json:"version"`
	Network      string           `json:"network"`
	Domain       string           `json:"domain"`
	Member       string           `json:"member"`
	View         uint64           `json:"view"`
	Height       uint64           `json:"height"`
	Previous     string           `json:"previous"`
	Changing     bool             `json:"changing_view"`
	Pending      *Command         `json:"pending,omitempty"`
	Round        PBFTRound        `json:"round"`
	Prepared     *PBFTPrepared    `json:"prepared,omitempty"`
	Changes      []PBFTViewChange `json:"changes,omitempty"`
	NewView      *PBFTNewView     `json:"new_view,omitempty"`
	LastDecision *PBFTDecision    `json:"last_decision,omitempty"`
}
type PBFTResult struct {
	Decision PBFTDecision `json:"decision"`
	Vote     Vote         `json:"vote"`
}
type PBFTStatus struct {
	Network      string `json:"network"`
	Domain       string `json:"domain"`
	Member       string `json:"member"`
	View         uint64 `json:"view"`
	Height       uint64 `json:"height"`
	Previous     string `json:"previous"`
	Leader       string `json:"leader"`
	ChangingView bool   `json:"changing_view"`
}

// Callbacks must not reenter the engine. Execute verifies consensus and atomically
// commits state/journal before returning a signed executed receipt. Persist must
// synchronously commit the metadata and synchronize the storage device.
type PBFTCallbacks struct {
	Head          func() (uint64, string)
	Evaluate      func(Proposal) (Entry, error)
	Persist       func(PBFTPersistent) error
	Execute       func(PBFTDecision) (Vote, error)
	History       func(uint64) ([]PBFTDecision, error)
	Find          func(string) (*PBFTDecision, error)
	NextTimestamp func() uint64
}

func PBFTLeader(cfg Config, domain string, view uint64) string {
	m := cfg.Committees[domain].Members
	if len(m) == 0 {
		return ""
	}
	return m[view%uint64(len(m))].ID
}
func pbftVoteBytes(v PBFTVote) []byte {
	v.Signature = ""
	b, _ := json.Marshal(v)
	return append([]byte("rfchain-pbft-"+v.Stage+"-v3:"), b...)
}
func SignPBFTVote(v PBFTVote, key ed25519.PrivateKey) PBFTVote {
	v.Signature = hex.EncodeToString(ed25519.Sign(key, pbftVoteBytes(v)))
	return v
}
func pbftMemberKey(cfg Config, domain, member string) (ed25519.PublicKey, error) {
	c, ok := cfg.Committees[domain]
	if !ok || len(c.Members) < 4 || len(c.Members)%3 != 1 {
		return nil, errors.New("invalid PBFT committee")
	}
	ids, keys := map[string]bool{}, map[string]bool{}
	var result ed25519.PublicKey
	for _, m := range c.Members {
		pub, err := hex.DecodeString(m.PublicKey)
		canonical := hex.EncodeToString(pub)
		if err != nil || len(pub) != ed25519.PublicKeySize || m.ID == "" || ids[m.ID] || keys[canonical] {
			return nil, errors.New("invalid PBFT member identity/key")
		}
		ids[m.ID], keys[canonical] = true, true
		if m.ID == member {
			result = ed25519.PublicKey(pub)
		}
	}
	if result == nil {
		return nil, errors.New("unknown PBFT signer")
	}
	return result, nil
}
func VerifyPBFTVote(cfg Config, v PBFTVote, stage string) error {
	if v.Network != cfg.Network || v.Stage != stage || v.Height == 0 || v.Previous == "" || v.Digest == "" {
		return errors.New("invalid PBFT vote context")
	}
	if stage != PBFTPrePrepareStage && stage != PBFTPrepareStage && stage != PBFTCommitStage {
		return errors.New("unknown PBFT stage")
	}
	pub, err := pbftMemberKey(cfg, v.Domain, v.Member)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(v.Signature)
	if err != nil || !ed25519.Verify(pub, pbftVoteBytes(v), sig) {
		return errors.New("invalid PBFT signature")
	}
	return nil
}
func pbftVoteMatches(v PBFTVote, p PBFTPrePrepare) bool {
	b := p.Vote
	return v.Network == b.Network && v.Domain == b.Domain && v.View == b.View && v.Height == b.Height && v.Previous == b.Previous && v.Digest == b.Digest
}
func VerifyPBFTPrePrepare(cfg Config, p PBFTPrePrepare) error {
	if err := VerifyPBFTVote(cfg, p.Vote, PBFTPrePrepareStage); err != nil {
		return err
	}
	if p.Vote.Member != PBFTLeader(cfg, p.Vote.Domain, p.Vote.View) {
		return errors.New("PRE-PREPARE was not signed by current primary")
	}
	q, e := p.Value.Proposal, p.Value.Entry
	if e.Network != p.Vote.Network || e.Domain != p.Vote.Domain || e.Height != p.Vote.Height || e.Previous != p.Vote.Previous || q.Height != e.Height || q.Previous != e.Previous || q.Timestamp != e.Timestamp || e.CommandHash != CommandHash(q.Command) || e.StateRoot == "" || EntryHash(e) != p.Vote.Digest {
		return errors.New("PRE-PREPARE value/digest mismatch")
	}
	return nil
}
func verifyPBFTQuorum(cfg Config, p PBFTPrePrepare, votes []PBFTVote, stage string) error {
	seen := map[string]bool{}
	for _, v := range votes {
		if seen[v.Member] {
			return errors.New("duplicate PBFT quorum signer")
		}
		seen[v.Member] = true
		if err := VerifyPBFTVote(cfg, v, stage); err != nil {
			return err
		}
		if !pbftVoteMatches(v, p) {
			return errors.New("PBFT quorum has conflicting view/sequence/digest")
		}
	}
	if len(seen) < Quorum(len(cfg.Committees[p.Vote.Domain].Members)) {
		return errors.New("insufficient PBFT quorum")
	}
	return nil
}
func VerifyPBFTPrepared(cfg Config, p PBFTPrepared) error {
	if err := VerifyPBFTPrePrepare(cfg, p.PrePrepare); err != nil {
		return err
	}
	return verifyPBFTQuorum(cfg, p.PrePrepare, p.Prepares, PBFTPrepareStage)
}
func VerifyPBFTDecision(cfg Config, d PBFTDecision) error {
	if err := VerifyPBFTPrepared(cfg, d.Prepared); err != nil {
		return err
	}
	return verifyPBFTQuorum(cfg, d.Prepared.PrePrepare, d.Commits, PBFTCommitStage)
}
func pbftViewChangeBytes(v PBFTViewChange) []byte {
	v.Signature = ""
	b, _ := json.Marshal(v)
	return append([]byte("rfchain-pbft-view-change-v3:"), b...)
}
func SignPBFTViewChange(v PBFTViewChange, key ed25519.PrivateKey) PBFTViewChange {
	v.Signature = hex.EncodeToString(ed25519.Sign(key, pbftViewChangeBytes(v)))
	return v
}
func VerifyPBFTViewChange(cfg Config, v PBFTViewChange) error {
	if v.Network != cfg.Network || v.View == 0 || v.Height == 0 || v.Previous == "" {
		return errors.New("invalid VIEW-CHANGE context")
	}
	pub, err := pbftMemberKey(cfg, v.Domain, v.Member)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(v.Signature)
	if err != nil || !ed25519.Verify(pub, pbftViewChangeBytes(v), sig) {
		return errors.New("invalid VIEW-CHANGE signature")
	}
	if v.Prepared != nil {
		if err := VerifyPBFTPrepared(cfg, *v.Prepared); err != nil {
			return err
		}
		p := v.Prepared.PrePrepare.Vote
		if p.Network != v.Network || p.Domain != v.Domain || p.Height != v.Height || p.Previous != v.Previous || p.View >= v.View {
			return errors.New("VIEW-CHANGE prepared evidence context mismatch")
		}
	}
	return nil
}
func pbftNewViewBytes(v PBFTNewView) []byte {
	v.Signature = ""
	b, _ := json.Marshal(v)
	return append([]byte("rfchain-pbft-new-view-v3:"), b...)
}
func SignPBFTNewView(v PBFTNewView, key ed25519.PrivateKey) PBFTNewView {
	v.Signature = hex.EncodeToString(ed25519.Sign(key, pbftNewViewBytes(v)))
	return v
}
func selectedPrepared(changes []PBFTViewChange) (*PBFTPrepared, error) {
	var highest *PBFTPrepared
	for _, c := range changes {
		p := c.Prepared
		if p == nil {
			continue
		}
		if highest == nil || p.PrePrepare.Vote.View > highest.PrePrepare.Vote.View {
			highest = p
			continue
		}
		if p.PrePrepare.Vote.View == highest.PrePrepare.Vote.View && p.PrePrepare.Vote.Digest != highest.PrePrepare.Vote.Digest {
			return nil, errors.New("conflicting highest prepared certificates")
		}
	}
	return highest, nil
}
func VerifyPBFTNewView(cfg Config, v PBFTNewView) error {
	if v.Network != cfg.Network || v.View == 0 || v.Height == 0 || v.Previous == "" || v.Member != PBFTLeader(cfg, v.Domain, v.View) {
		return errors.New("invalid NEW-VIEW context/primary")
	}
	pub, err := pbftMemberKey(cfg, v.Domain, v.Member)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(v.Signature)
	if err != nil || !ed25519.Verify(pub, pbftNewViewBytes(v), sig) {
		return errors.New("invalid NEW-VIEW signature")
	}
	seen := map[string]bool{}
	for _, c := range v.Changes {
		if seen[c.Member] {
			return errors.New("duplicate VIEW-CHANGE signer")
		}
		seen[c.Member] = true
		if err := VerifyPBFTViewChange(cfg, c); err != nil {
			return err
		}
		if c.Network != v.Network || c.Domain != v.Domain || c.View != v.View || c.Height != v.Height || c.Previous != v.Previous {
			return errors.New("NEW-VIEW changes do not describe one slot")
		}
	}
	if len(seen) < Quorum(len(cfg.Committees[v.Domain].Members)) {
		return errors.New("NEW-VIEW lacks VIEW-CHANGE quorum")
	}
	highest, err := selectedPrepared(v.Changes)
	if err != nil {
		return err
	}
	if highest != nil && (v.Value == nil || Hash(*v.Value) != Hash(highest.PrePrepare.Value)) {
		return errors.New("NEW-VIEW did not preserve highest prepared request")
	}
	if v.Value != nil {
		q, e := v.Value.Proposal, v.Value.Entry
		if e.Network != v.Network || e.Domain != v.Domain || e.Height != v.Height || e.Previous != v.Previous || q.Height != v.Height || q.Previous != v.Previous || q.Timestamp != e.Timestamp || e.CommandHash != CommandHash(q.Command) || e.StateRoot == "" {
			return errors.New("NEW-VIEW value context mismatch")
		}
	}
	return nil
}

type PBFTEngine struct {
	mu                      sync.Mutex
	cfg                     Config
	domain, member          string
	key                     ed25519.PrivateKey
	hooks                   PBFTCallbacks
	persistent              PBFTPersistent
	client                  *http.Client
	timeout                 time.Duration
	lastProgress, lastRetry time.Time
	futureChanges           map[uint64]map[string]PBFTViewChange
	results                 map[string]PBFTResult
	stopped                 bool
	stop, done              chan struct{}
	notify                  chan struct{}
	catchingUp              bool
}

func clonePBFT[T any](value T) T {
	b, _ := json.Marshal(value)
	var result T
	_ = json.Unmarshal(b, &result)
	return result
}
func NewPBFTEngine(cfg Config, domain, member string, key ed25519.PrivateKey, restored *PBFTPersistent, hooks PBFTCallbacks) (*PBFTEngine, error) {
	cfg = clonePBFT(cfg)
	pub, err := pbftMemberKey(cfg, domain, member)
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(pub, key.Public().(ed25519.PublicKey)) {
		return nil, errors.New("PBFT private key/identity mismatch")
	}
	if hooks.Head == nil || hooks.Evaluate == nil || hooks.Persist == nil || hooks.Execute == nil || hooks.History == nil {
		return nil, errors.New("missing PBFT persistence/ledger callbacks")
	}
	height, previous := hooks.Head()
	if height == ^uint64(0) {
		return nil, errors.New("PBFT sequence exhausted")
	}
	e := &PBFTEngine{cfg: cfg, domain: domain, member: member, key: append(ed25519.PrivateKey(nil), key...), hooks: hooks, client: &http.Client{Timeout: 1500 * time.Millisecond}, timeout: 2 * time.Second, lastProgress: time.Now(), futureChanges: map[uint64]map[string]PBFTViewChange{}, results: map[string]PBFTResult{}, stop: make(chan struct{}), done: make(chan struct{}), notify: make(chan struct{}, 1)}
	e.persistent = PBFTPersistent{Version: 3, Network: cfg.Network, Domain: domain, Member: member, Height: height + 1, Previous: previous}
	if restored != nil {
		e.persistent = clonePBFT(*restored)
		if err := e.validateRestored(height, previous); err != nil {
			return nil, err
		}
	} else if err := hooks.Persist(e.persistent); err != nil {
		return nil, err
	}
	if e.persistent.LastDecision != nil {
		d := *e.persistent.LastDecision
		n := d.Prepared.PrePrepare.Vote.Height
		if n == height || n == height+1 {
			v, err := hooks.Execute(d)
			if err != nil {
				return nil, fmt.Errorf("restore PBFT decision: %w", err)
			}
			e.results[d.Prepared.PrePrepare.Value.Entry.CommandHash] = PBFTResult{Decision: d, Vote: v}
			if n == height+1 {
				height, previous = hooks.Head()
			}
			if e.persistent.Height <= height {
				e.advanceLocked(d, height, previous)
				if err := hooks.Persist(e.persistent); err != nil {
					return nil, err
				}
			}
		}
	}
	go e.loop()
	return e, nil
}

func (e *PBFTEngine) validateRestored(height uint64, previous string) error {
	s := e.persistent
	if s.Version != 3 || s.Network != e.cfg.Network || s.Domain != e.domain || s.Member != e.member || s.Height < height || s.Height > height+1 {
		return errors.New("PBFT metadata identity/height mismatch")
	}
	if s.Height == height+1 && s.Previous != previous {
		return errors.New("PBFT metadata parent mismatch")
	}
	if s.LastDecision != nil {
		if err := VerifyPBFTDecision(e.cfg, *s.LastDecision); err != nil {
			return err
		}
	}
	if s.Height == height && (s.LastDecision == nil || s.LastDecision.Prepared.PrePrepare.Vote.Height != height) {
		return errors.New("PBFT metadata is behind committed history")
	}
	if s.Prepared != nil {
		if err := VerifyPBFTPrepared(e.cfg, *s.Prepared); err != nil {
			return err
		}
		p := s.Prepared.PrePrepare.Vote
		if p.Height != s.Height || p.Previous != s.Previous || p.View > s.View {
			return errors.New("invalid restored prepared lock")
		}
	}
	if p := s.Round.PrePrepare; p != nil {
		if err := VerifyPBFTPrePrepare(e.cfg, *p); err != nil {
			return err
		}
		if p.Vote.View != s.View || p.Vote.Height != s.Height || p.Vote.Previous != s.Previous {
			return errors.New("invalid restored proposal context")
		}
	}
	for _, pair := range []struct {
		v     *PBFTVote
		stage string
	}{{s.Round.OwnPrepare, PBFTPrepareStage}, {s.Round.OwnCommit, PBFTCommitStage}} {
		if pair.v != nil {
			if pair.v.Member != e.member || pair.v.View != s.View || pair.v.Height != s.Height || pair.v.Previous != s.Previous {
				return errors.New("restored local vote context mismatch")
			}
			if err := VerifyPBFTVote(e.cfg, *pair.v, pair.stage); err != nil {
				return err
			}
		}
	}
	if s.NewView != nil {
		if err := VerifyPBFTNewView(e.cfg, *s.NewView); err != nil {
			return err
		}
		if s.NewView.Domain != e.domain || s.NewView.View != s.View || s.NewView.Height != s.Height || s.NewView.Previous != s.Previous {
			return errors.New("restored NEW-VIEW context mismatch")
		}
	}
	seen := map[string]bool{}
	for _, v := range s.Changes {
		if err := VerifyPBFTViewChange(e.cfg, v); err != nil {
			return err
		}
		if seen[v.Member] || v.Domain != e.domain || v.View != s.View || v.Height != s.Height || v.Previous != s.Previous {
			return errors.New("restored VIEW-CHANGE context mismatch")
		}
		seen[v.Member] = true
	}
	for _, group := range []struct {
		votes []PBFTVote
		stage string
	}{{s.Round.Prepares, PBFTPrepareStage}, {s.Round.Commits, PBFTCommitStage}} {
		seen = map[string]bool{}
		for _, v := range group.votes {
			if err := VerifyPBFTVote(e.cfg, v, group.stage); err != nil {
				return err
			}
			if seen[v.Member] || v.Domain != e.domain || v.View != s.View || v.Height != s.Height || v.Previous != s.Previous {
				return errors.New("restored peer vote context mismatch")
			}
			seen[v.Member] = true
		}
	}
	for _, v := range []*PBFTVote{s.Round.OwnPrepare, s.Round.OwnCommit} {
		if v != nil && (s.Round.PrePrepare == nil || !pbftVoteMatches(*v, *s.Round.PrePrepare)) {
			return errors.New("restored local vote lacks matching proposal")
		}
	}
	if s.Round.OwnCommit != nil && (s.Prepared == nil || !pbftVoteMatches(*s.Round.OwnCommit, s.Prepared.PrePrepare)) {
		return errors.New("restored COMMIT lacks prepared quorum")
	}
	return nil
}
func (e *PBFTEngine) persistLocked() error {
	err := e.hooks.Persist(clonePBFT(e.persistent))
	if err != nil && !e.stopped {
		e.stopped = true
		close(e.stop)
	}
	return err
}
func (e *PBFTEngine) voteLocked(stage string, value PBFTValue) PBFTVote {
	return SignPBFTVote(PBFTVote{Network: e.cfg.Network, Domain: e.domain, View: e.persistent.View, Height: value.Entry.Height, Previous: value.Entry.Previous, Digest: EntryHash(value.Entry), Stage: stage, Member: e.member}, e.key)
}
func (e *PBFTEngine) send(member Member, env PBFTEnvelope) {
	if member.ID == e.member {
		_ = e.Handle(env)
		return
	}
	body, _ := json.Marshal(env)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.URL, "/")+"/pbft/message", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}
func (e *PBFTEngine) broadcast(env PBFTEnvelope) {
	for _, m := range e.cfg.Committees[e.domain].Members {
		go e.send(m, clonePBFT(env))
	}
}
func addPBFTVote(votes []PBFTVote, v PBFTVote) ([]PBFTVote, error) {
	for _, old := range votes {
		if old.Member == v.Member {
			if old.Signature != v.Signature {
				return votes, errors.New("member equivocated within voting stage")
			}
			return votes, nil
		}
	}
	return append(votes, v), nil
}
func matchingVotes(votes []PBFTVote, p PBFTPrePrepare) []PBFTVote {
	out := []PBFTVote{}
	for _, v := range votes {
		if pbftVoteMatches(v, p) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Member < out[j].Member })
	return out
}
func (e *PBFTEngine) advanceLocked(d PBFTDecision, height uint64, previous string) {
	pending := e.persistent.Pending
	if pending != nil && CommandHash(*pending) == d.Prepared.PrePrepare.Value.Entry.CommandHash {
		pending = nil
	}
	view := e.persistent.View
	if d.Prepared.PrePrepare.Vote.View > view {
		view = d.Prepared.PrePrepare.Vote.View
	}
	e.persistent = PBFTPersistent{Version: 3, Network: e.cfg.Network, Domain: e.domain, Member: e.member, View: view, Height: height + 1, Previous: previous, Pending: pending, LastDecision: &d}
	e.lastProgress = time.Now()
	select {
	case e.notify <- struct{}{}:
	default:
	}
}
func (e *PBFTEngine) executeLocked(d PBFTDecision) error {
	if err := VerifyPBFTDecision(e.cfg, d); err != nil {
		return err
	}
	v := d.Prepared.PrePrepare.Vote
	height, previous := e.hooks.Head()
	if v.Height > height+1 {
		return errors.New("decision needs history catch-up")
	}
	if v.Height == height+1 && v.Previous != previous {
		return errors.New("decision parent differs from committed head")
	}
	if v.Height > height {
		e.persistent.LastDecision = &d
		if err := e.persistLocked(); err != nil {
			return err
		}
	}
	receipt, err := e.hooks.Execute(d)
	if err != nil {
		return err
	}
	e.results[d.Prepared.PrePrepare.Value.Entry.CommandHash] = PBFTResult{Decision: clonePBFT(d), Vote: receipt}
	if v.Height > height {
		height, previous = e.hooks.Head()
		e.advanceLocked(d, height, previous)
		if err := e.persistLocked(); err != nil {
			return err
		}
	}
	return nil
}
func (e *PBFTEngine) progressLocked() ([]PBFTEnvelope, error) {
	s := &e.persistent
	p := s.Round.PrePrepare
	if p == nil || s.Changing {
		return nil, nil
	}
	out := []PBFTEnvelope{}
	prepares := matchingVotes(s.Round.Prepares, *p)
	if len(prepares) >= Quorum(len(e.cfg.Committees[e.domain].Members)) && s.Round.OwnCommit == nil {
		prepared := PBFTPrepared{PrePrepare: *p, Prepares: prepares}
		if err := VerifyPBFTPrepared(e.cfg, prepared); err != nil {
			return nil, err
		}
		s.Prepared = &prepared
		vote := e.voteLocked(PBFTCommitStage, p.Value)
		s.Round.OwnCommit = &vote
		s.Round.Commits, _ = addPBFTVote(s.Round.Commits, vote)
		if err := e.persistLocked(); err != nil {
			return nil, err
		}
		out = append(out, PBFTEnvelope{Commit: &vote})
		e.lastProgress = time.Now()
	}
	commits := matchingVotes(s.Round.Commits, *p)
	if s.Prepared != nil && len(commits) >= Quorum(len(e.cfg.Committees[e.domain].Members)) {
		d := PBFTDecision{Prepared: *s.Prepared, Commits: commits}
		if err := e.executeLocked(d); err != nil {
			return nil, err
		}
		out = append(out, PBFTEnvelope{Decision: &d})
	}
	return out, nil
}
func (e *PBFTEngine) Handle(env PBFTEnvelope) error {
	count := 0
	for _, ok := range []bool{env.Request != nil, env.PrePrepare != nil, env.Prepare != nil, env.Commit != nil, env.ViewChange != nil, env.NewView != nil, env.Decision != nil} {
		if ok {
			count++
		}
	}
	if count != 1 {
		return errors.New("one PBFT message required")
	}
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return errors.New("PBFT stopped")
	}
	out, err := e.handleLocked(env)
	e.mu.Unlock()
	if err == nil {
		for _, m := range out {
			e.broadcast(m)
		}
	}
	return err
}
func (e *PBFTEngine) handleLocked(env PBFTEnvelope) ([]PBFTEnvelope, error) {
	s := &e.persistent
	if env.Request != nil {
		c := *env.Request
		if s.Pending != nil {
			return nil, nil
		}
		if e.hooks.Find != nil {
			d, err := e.hooks.Find(CommandHash(c))
			if err != nil {
				return nil, err
			}
			if d != nil {
				return nil, nil
			}
		}
		if _, err := e.hooks.Evaluate(e.proposalLocked(c)); err != nil {
			return nil, err
		}
		s.Pending = &c
		if err := e.persistLocked(); err != nil {
			return nil, err
		}
		e.lastProgress = time.Now()
		return []PBFTEnvelope{{Request: &c}}, nil
	}
	if env.Decision != nil {
		d := *env.Decision
		if d.Prepared.PrePrepare.Vote.Domain != e.domain {
			return nil, errors.New("wrong decision domain")
		}
		return nil, e.executeLocked(d)
	}
	if env.PrePrepare != nil {
		p := *env.PrePrepare
		if err := VerifyPBFTPrePrepare(e.cfg, p); err != nil {
			return nil, err
		}
		v := p.Vote
		if s.Changing || v.Domain != e.domain || v.View != s.View || v.Height != s.Height || v.Previous != s.Previous {
			return nil, errors.New("PRE-PREPARE outside active slot")
		}
		if s.Round.PrePrepare != nil && s.Round.PrePrepare.Vote.Digest != v.Digest {
			return nil, errors.New("primary equivocated")
		}
		if s.NewView != nil && s.NewView.Value != nil && EntryHash(s.NewView.Value.Entry) != v.Digest {
			return nil, errors.New("PRE-PREPARE differs from certified NEW-VIEW value")
		}
		// Fresh proposals use committee wall clocks. An already prepared value
		// retains its immutable timestamp across a certified leader change.
		preserved := s.NewView != nil && s.Prepared != nil && EntryHash(s.Prepared.PrePrepare.Value.Entry) == v.Digest
		if e.cfg.Consensus == "pbft-v3" && s.Round.PrePrepare == nil && !preserved {
			now := uint64(time.Now().UnixMilli())
			if p.Value.Proposal.Timestamp+250 < now || p.Value.Proposal.Timestamp > now+250 {
				return nil, errors.New("fresh PRE-PREPARE timestamp outside clock-skew bound")
			}
		}
		entry, err := e.hooks.Evaluate(p.Value.Proposal)
		if err != nil {
			return nil, err
		}
		if EntryHash(entry) != v.Digest {
			return nil, errors.New("PRE-PREPARE does not match local execution")
		}
		if s.Round.OwnPrepare != nil && s.Round.OwnPrepare.Digest != v.Digest {
			return nil, errors.New("durable prepare vote forbids conflicting proposal")
		}
		s.Round.PrePrepare = &p
		out := []PBFTEnvelope{}
		if s.Round.OwnPrepare == nil {
			vote := e.voteLocked(PBFTPrepareStage, p.Value)
			s.Round.OwnPrepare = &vote
			s.Round.Prepares, _ = addPBFTVote(s.Round.Prepares, vote)
			if err := e.persistLocked(); err != nil {
				return nil, err
			}
			out = append(out, PBFTEnvelope{Prepare: &vote})
			e.lastProgress = time.Now()
		}
		next, err := e.progressLocked()
		return append(out, next...), err
	}
	if env.Prepare != nil || env.Commit != nil {
		v, stage := env.Prepare, PBFTPrepareStage
		if env.Commit != nil {
			v, stage = env.Commit, PBFTCommitStage
		}
		if err := VerifyPBFTVote(e.cfg, *v, stage); err != nil {
			return nil, err
		}
		if s.Changing || v.Domain != e.domain || v.View != s.View || v.Height != s.Height || v.Previous != s.Previous {
			return nil, errors.New("vote outside active slot")
		}
		var err error
		if stage == PBFTPrepareStage {
			s.Round.Prepares, err = addPBFTVote(s.Round.Prepares, *v)
		} else {
			s.Round.Commits, err = addPBFTVote(s.Round.Commits, *v)
		}
		if err != nil {
			return nil, err
		}
		if err = e.persistLocked(); err != nil {
			return nil, err
		}
		return e.progressLocked()
	}
	if env.ViewChange != nil {
		return e.receiveViewChangeLocked(*env.ViewChange)
	}
	if env.NewView != nil {
		v := *env.NewView
		if err := VerifyPBFTNewView(e.cfg, v); err != nil {
			return nil, err
		}
		if v.Domain != e.domain || v.View < s.View || v.Height != s.Height || v.Previous != s.Previous {
			return nil, errors.New("NEW-VIEW outside active sequence")
		}
		if s.NewView != nil && s.NewView.View == v.View && Hash(*s.NewView) != Hash(v) {
			return nil, errors.New("primary equivocated on NEW-VIEW")
		}
		s.View = v.View
		if s.NewView != nil && s.NewView.View == v.View && !s.Changing {
			return nil, nil
		}
		s.Changing = false
		s.Round = PBFTRound{}
		s.NewView = &v
		s.Changes = v.Changes
		highest, err := selectedPrepared(v.Changes)
		if err != nil {
			return nil, err
		}
		s.Prepared = highest
		if err = e.persistLocked(); err != nil {
			return nil, err
		}
		e.lastProgress = time.Now()
		if e.member == PBFTLeader(e.cfg, e.domain, s.View) && v.Value != nil {
			p := PBFTPrePrepare{Vote: e.voteLocked(PBFTPrePrepareStage, *v.Value), Value: *v.Value}
			return []PBFTEnvelope{{PrePrepare: &p}}, nil
		}
		return nil, nil
	}
	return nil, errors.New("unknown PBFT message")
}
func (e *PBFTEngine) beginViewChangeLocked(view uint64) (PBFTViewChange, error) {
	s := &e.persistent
	if view <= s.View {
		return PBFTViewChange{}, errors.New("view must advance")
	}
	s.View = view
	s.Changing = true
	s.Round = PBFTRound{}
	s.NewView = nil
	s.Changes = nil
	v := SignPBFTViewChange(PBFTViewChange{Network: e.cfg.Network, Domain: e.domain, View: view, Height: s.Height, Previous: s.Previous, Member: e.member, Prepared: s.Prepared}, e.key)
	s.Changes = []PBFTViewChange{v}
	if err := e.persistLocked(); err != nil {
		return PBFTViewChange{}, err
	}
	e.lastProgress = time.Now()
	return v, nil
}
func (e *PBFTEngine) receiveViewChangeLocked(v PBFTViewChange) ([]PBFTEnvelope, error) {
	if err := VerifyPBFTViewChange(e.cfg, v); err != nil {
		return nil, err
	}
	s := &e.persistent
	if v.Domain != e.domain || v.Height != s.Height || v.Previous != s.Previous || v.View < s.View {
		return nil, errors.New("VIEW-CHANGE outside active sequence")
	}
	out := []PBFTEnvelope{}
	if v.View > s.View {
		if e.futureChanges[v.View] == nil {
			e.futureChanges[v.View] = map[string]PBFTViewChange{}
		}
		e.futureChanges[v.View][v.Member] = v
		if len(e.futureChanges[v.View]) < (len(e.cfg.Committees[e.domain].Members)-1)/3+1 {
			return nil, nil
		}
		own, err := e.beginViewChangeLocked(v.View)
		if err != nil {
			return nil, err
		}
		out = append(out, PBFTEnvelope{ViewChange: &own})
		for _, c := range e.futureChanges[v.View] {
			if c.Member != e.member {
				s.Changes = append(s.Changes, c)
			}
		}
	}
	found := false
	for _, old := range s.Changes {
		if old.Member == v.Member {
			found = true
			if Hash(old) != Hash(v) {
				return nil, errors.New("VIEW-CHANGE equivocation")
			}
		}
	}
	if !found {
		s.Changes = append(s.Changes, v)
	}
	if err := e.persistLocked(); err != nil {
		return nil, err
	}
	if s.Changing && len(s.Changes) >= Quorum(len(e.cfg.Committees[e.domain].Members)) && e.member == PBFTLeader(e.cfg, e.domain, s.View) {
		if s.NewView != nil {
			return out, nil
		}
		highest, err := selectedPrepared(s.Changes)
		if err != nil {
			return nil, err
		}
		var value *PBFTValue
		if highest != nil {
			x := highest.PrePrepare.Value
			value = &x
		} else if s.Pending != nil {
			p := e.proposalLocked(*s.Pending)
			entry, err := e.hooks.Evaluate(p)
			if err == nil {
				x := PBFTValue{Proposal: p, Entry: entry}
				value = &x
			}
		}
		changes := clonePBFT(s.Changes)
		sort.Slice(changes, func(i, j int) bool { return changes[i].Member < changes[j].Member })
		nv := SignPBFTNewView(PBFTNewView{Network: e.cfg.Network, Domain: e.domain, View: s.View, Height: s.Height, Previous: s.Previous, Member: e.member, Changes: changes, Value: value}, e.key)
		s.NewView = &nv
		if err := e.persistLocked(); err != nil {
			return nil, err
		}
		out = append(out, PBFTEnvelope{NewView: &nv})
	}
	return out, nil
}
func (e *PBFTEngine) proposalLocked(c Command) Proposal {
	ts := uint64(time.Now().UnixMilli())
	if e.hooks.NextTimestamp != nil {
		ts = e.hooks.NextTimestamp()
	}
	return Proposal{Height: e.persistent.Height, Previous: e.persistent.Previous, Timestamp: ts, Command: c}
}
func (e *PBFTEngine) Submit(ctx context.Context, c Command) (PBFTDecision, Vote, error) {
	hash := CommandHash(c)
	for {
		e.mu.Lock()
		if e.stopped {
			e.mu.Unlock()
			return PBFTDecision{}, Vote{}, errors.New("PBFT stopped")
		}
		if r, ok := e.results[hash]; ok {
			e.mu.Unlock()
			return r.Decision, r.Vote, nil
		}
		if e.hooks.Find != nil {
			d, err := e.hooks.Find(hash)
			if err != nil {
				e.mu.Unlock()
				return PBFTDecision{}, Vote{}, err
			}
			if d != nil {
				v, err := e.hooks.Execute(*d)
				e.mu.Unlock()
				return *d, v, err
			}
		}
		if e.persistent.Pending != nil && CommandHash(*e.persistent.Pending) != hash {
			e.mu.Unlock()
			select {
			case <-ctx.Done():
				return PBFTDecision{}, Vote{}, ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
			continue
		}
		if e.persistent.Pending == nil {
			if _, err := e.hooks.Evaluate(e.proposalLocked(c)); err != nil {
				e.mu.Unlock()
				return PBFTDecision{}, Vote{}, err
			}
			x := clonePBFT(c)
			e.persistent.Pending = &x
			if err := e.persistLocked(); err != nil {
				e.mu.Unlock()
				return PBFTDecision{}, Vote{}, err
			}
			e.lastProgress = time.Now()
			e.mu.Unlock()
			e.broadcast(PBFTEnvelope{Request: &x})
			continue
		}
		e.mu.Unlock()
		select {
		case <-ctx.Done():
			return PBFTDecision{}, Vote{}, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}
func (e *PBFTEngine) loop() {
	defer close(e.done)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-e.stop:
			return
		case <-ticker.C:
			e.mu.Lock()
			if e.stopped {
				e.mu.Unlock()
				return
			}
			s := &e.persistent
			out := []PBFTEnvelope{}
			if time.Since(e.lastRetry) >= 500*time.Millisecond {
				e.lastRetry = time.Now()
				if s.Pending != nil {
					x := *s.Pending
					out = append(out, PBFTEnvelope{Request: &x})
				}
				if s.Changing {
					for _, v := range s.Changes {
						if v.Member == e.member {
							x := v
							out = append(out, PBFTEnvelope{ViewChange: &x})
						}
					}
				} else {
					if s.Round.PrePrepare != nil && s.Round.PrePrepare.Vote.Member == e.member {
						x := *s.Round.PrePrepare
						out = append(out, PBFTEnvelope{PrePrepare: &x})
					}
					if s.Round.OwnPrepare != nil {
						x := *s.Round.OwnPrepare
						out = append(out, PBFTEnvelope{Prepare: &x})
					}
					if s.Round.OwnCommit != nil {
						x := *s.Round.OwnCommit
						out = append(out, PBFTEnvelope{Commit: &x})
					}
				}
			}
			if s.Pending != nil && !s.Changing && s.Round.PrePrepare == nil && e.member == PBFTLeader(e.cfg, e.domain, s.View) {
				p := e.proposalLocked(*s.Pending)
				entry, err := e.hooks.Evaluate(p)
				if err == nil {
					value := PBFTValue{Proposal: p, Entry: entry}
					pp := PBFTPrePrepare{Vote: e.voteLocked(PBFTPrePrepareStage, value), Value: value}
					out = append(out, PBFTEnvelope{PrePrepare: &pp})
				} else {
					s.Pending = nil
					_ = e.persistLocked()
				}
			}
			if (s.Pending != nil || s.Round.PrePrepare != nil || s.Changing) && time.Since(e.lastProgress) >= e.timeout {
				if v, err := e.beginViewChangeLocked(s.View + 1); err == nil {
					out = append(out, PBFTEnvelope{ViewChange: &v})
				}
			}
			if s.NewView != nil {
				v := *s.NewView
				if v.Member == e.member && time.Since(e.lastRetry) < 100*time.Millisecond {
					out = append(out, PBFTEnvelope{NewView: &v})
				}
			}
			if e.stopped {
				e.mu.Unlock()
				return
			}
			e.mu.Unlock()
			for _, env := range out {
				e.broadcast(env)
			}
			go e.catchUp()
		}
	}
}
func (e *PBFTEngine) catchUp() {
	e.mu.Lock()
	if e.stopped || e.catchingUp {
		e.mu.Unlock()
		return
	}
	e.catchingUp = true
	e.mu.Unlock()
	defer func() { e.mu.Lock(); e.catchingUp = false; e.mu.Unlock() }()
	height, _ := e.hooks.Head()
	for _, m := range e.cfg.Committees[e.domain].Members {
		if m.ID == e.member {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, m.URL+"/pbft/history?from="+strconv.FormatUint(height+1, 10), nil)
		resp, err := e.client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		var history []PBFTDecision
		err = json.NewDecoder(io.LimitReader(resp.Body, replicaBodyLimit)).Decode(&history)
		_ = resp.Body.Close()
		cancel()
		if err != nil {
			continue
		}
		for _, d := range history {
			if VerifyPBFTDecision(e.cfg, d) != nil {
				break
			}
			if err = e.Handle(PBFTEnvelope{Decision: &d}); err != nil {
				break
			}
			height, _ = e.hooks.Head()
		}
		if len(history) > 0 {
			return
		}
	}
}
func (e *PBFTEngine) Close() {
	e.mu.Lock()
	if !e.stopped {
		e.stopped = true
		close(e.stop)
	}
	e.mu.Unlock()
	<-e.done
}
func (e *PBFTEngine) Snapshot() PBFTPersistent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return clonePBFT(e.persistent)
}
func (e *PBFTEngine) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/pbft/message", func(w http.ResponseWriter, r *http.Request) {
		var env PBFTEnvelope
		if err := decodeRequest(w, r, &env); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		if err := e.Handle(env); err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]bool{"accepted": true})
	})
	mux.HandleFunc("/pbft/request", func(w http.ResponseWriter, r *http.Request) {
		var c Command
		if err := decodeRequest(w, r, &c); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		d, v, err := e.Submit(ctx, c)
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, PBFTResult{Decision: d, Vote: v})
	})
	mux.HandleFunc("/pbft/history", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, 405, map[string]string{"error": "GET required"})
			return
		}
		from, err := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
		if err != nil || from == 0 {
			writeJSON(w, 400, map[string]string{"error": "positive from required"})
			return
		}
		history, err := e.hooks.History(from)
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, history)
	})
	mux.HandleFunc("/pbft/status", func(w http.ResponseWriter, r *http.Request) {
		s := e.Snapshot()
		writeJSON(w, 200, PBFTStatus{Network: e.cfg.Network, Domain: e.domain, Member: e.member, View: s.View, Height: s.Height, Previous: s.Previous, Leader: PBFTLeader(e.cfg, e.domain, s.View), ChangingView: s.Changing})
	})
	return mux
}
