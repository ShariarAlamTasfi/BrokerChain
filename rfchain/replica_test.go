package rfchain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/boltdb/bolt"
)

// Every network member has an independent on-disk DB and HTTP endpoint. The
// switch simulates transport loss without replacing quorum or persistence code.
type replicaTestMember struct {
	mu      sync.RWMutex
	replica *Replica
	server  *httptest.Server
	path    string
	down    atomic.Bool
}

type replicaTestNetwork struct {
	t       *testing.T
	h       *harness
	cfg     Config
	client  *Client
	members map[string][]*replicaTestMember
}

func replicaTestFixture(t *testing.T) *replicaTestNetwork {
	t.Helper()
	n := &replicaTestNetwork{t: t, h: fixture(t), members: map[string][]*replicaTestMember{}}
	n.cfg = n.h.cfg
	root := t.TempDir()
	for _, domain := range []string{"MS0", "TS0", "TS1"} {
		committee := n.cfg.Committees[domain]
		for i, member := range committee.Members {
			m := &replicaTestMember{path: filepath.Join(root, member.ID+".db")}
			r, err := NewReplica(n.cfg, domain, member.ID, n.h.members[domain][member.ID], m.path)
			if err != nil {
				t.Fatal(err)
			}
			m.replica = r
			m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if m.down.Load() {
					writeJSON(w, 503, map[string]string{"error": "test transport outage"})
					return
				}
				m.mu.RLock()
				defer m.mu.RUnlock()
				m.replica.Handler().ServeHTTP(w, request)
			}))
			committee.Members[i].URL = m.server.URL
			n.members[domain] = append(n.members[domain], m)
		}
		n.cfg.Committees[domain] = committee
	}
	n.client = NewClient(n.cfg)
	n.client.HTTPClient.Timeout = 2 * time.Second
	t.Cleanup(func() {
		for _, members := range n.members {
			for _, m := range members {
				m.server.Close()
				if err := m.replica.Close(); err != nil {
					t.Error(err)
				}
			}
		}
	})
	return n
}

func (n *replicaTestNetwork) command(kind string, p *PaymentTerms, actor string, proofs ...Certificate) Command {
	n.t.Helper()
	c := n.h.command(kind, p, actor, proofs...)
	if actor != "" {
		SignCommand(&c, n.h.keys[actor])
	}
	if kind == OpSourcePay && p != nil {
		SignBrokerCommand(&c, n.h.keys[p.Broker])
	}
	return c
}

func (n *replicaTestNetwork) commit(domain string, command Command) Certificate {
	n.t.Helper()
	cert, err := n.client.Commit(context.Background(), domain, command)
	if err != nil {
		n.t.Fatalf("commit %s on %s: %v", command.Type, domain, err)
	}
	n.agree(domain)
	return cert
}

func (n *replicaTestNetwork) agree(domain string) ReplicaSnapshot {
	n.t.Helper()
	first := n.members[domain][0].replica.Snapshot()
	for _, m := range n.members[domain][1:] {
		s := m.replica.Snapshot()
		if s.Height != first.Height || s.Hash != first.Hash || s.State.Root() != first.State.Root() {
			n.t.Fatalf("%s replicas disagree", domain)
		}
	}
	return first
}

func (n *replicaTestNetwork) total(want string) {
	n.t.Helper()
	states := map[string]*State{}
	for domain := range n.members {
		states[domain] = n.agree(domain).State
	}
	got, err := TotalConserved(states)
	if err != nil || got.String() != want {
		n.t.Fatalf("conservation got %v want %s: %v", got, want, err)
	}
}

func (n *replicaTestNetwork) restart() {
	n.t.Helper()
	for domain, members := range n.members {
		for i, m := range members {
			m.mu.Lock()
			if err := m.replica.Close(); err != nil {
				n.t.Fatal(err)
			}
			member := n.cfg.Committees[domain].Members[i]
			r, err := NewReplica(n.cfg, domain, member.ID, n.h.members[domain][member.ID], m.path)
			if err != nil {
				n.t.Fatal(err)
			}
			m.replica = r
			m.mu.Unlock()
		}
	}
	// Coordinator recovery must work without its former in-memory state.
	n.client = NewClient(n.cfg)
	n.client.HTTPClient.Timeout = 2 * time.Second
}

func TestReplicaDurableCompensationCrashBoundaries(t *testing.T) {
	n := replicaTestFixture(t)
	fund := n.command(OpFund, nil, "broker")
	fund.BrokerID = "broker"
	fund.Liquid = "200"
	SignCommand(&fund, n.h.keys["broker"])
	funded := n.commit("TS0", fund)
	reg := n.command(OpRegister, nil, "broker", funded)
	reg.BrokerID = "broker"
	SignCommand(&reg, n.h.keys["broker"])
	n.commit("MS0", reg)
	p := terms("durable-compensation", "70", 0)
	reserved := n.commit("MS0", n.command(OpReserve, p, "alice"))
	source := n.commit("TS0", n.command(OpSourcePay, p, "alice", reserved))
	n.commit("TS1", n.command(OpArm, p, "", source))
	attempt := n.command(OpAttempt, p, "broker")
	attempt.Attempt = &Attempt{Recipient: "bob", Value: "69"}
	SignCommand(&attempt, n.h.keys["broker"])
	closed := n.commit("TS1", attempt)
	compensation := n.command(OpCompensate, p, "", closed, source)
	authorized := n.commit("MS0", compensation)
	n.restart()
	n.total("1400")
	manager := n.agree("MS0").State
	if manager.Brokers["broker"].Deposit != "30" || manager.Outbox[p.ID].Acked || n.agree("TS1").State.Accounts["bob"] != "0" {
		t.Fatal("funded obligation was lost on restart")
	}
	root := manager.Root()
	n.commit("MS0", compensation)
	if n.agree("MS0").State.Root() != root {
		t.Fatal("replayed compensation repeated collateral debit")
	}
	delivery := n.command(OpDeliver, p, "", authorized)
	delivered := n.commit("TS1", delivery)
	n.restart()
	n.total("1400")
	if n.agree("TS1").State.Accounts["bob"] != "70" || n.agree("MS0").State.Outbox[p.ID].Acked {
		t.Fatal("delivery-before-ACK boundary was not restored")
	}
	root = n.agree("TS1").State.Root()
	n.commit("TS1", delivery)
	if n.agree("TS1").State.Root() != root {
		t.Fatal("replayed delivery repeated recipient credit")
	}
	ack := n.command(OpAck, p, "", delivered)
	n.commit("MS0", ack)
	n.restart()
	n.total("1400")
	if !n.agree("MS0").State.Outbox[p.ID].Acked || n.agree("MS0").State.Payments[p.ID].Status != "acked" {
		t.Fatal("ACK was not persisted")
	}
	root = n.agree("MS0").State.Root()
	n.commit("MS0", ack)
	if n.agree("MS0").State.Root() != root {
		t.Fatal("ACK replay changed financial state")
	}
	late := n.command(OpAttempt, p, "broker")
	late.Attempt = &Attempt{Recipient: "bob", Value: "70"}
	SignCommand(&late, n.h.keys["broker"])
	if _, err := n.client.Commit(context.Background(), "TS1", late); err == nil {
		t.Fatal("late normal payment accepted after compensation")
	}
	n.total("1400")
}

func TestReplicaPreparedLockSurvivesRestartAndCoordinatorRecovery(t *testing.T) {
	n := replicaTestFixture(t)
	command := n.command(OpTick, nil, "clock")
	command.Tick = 1
	SignCommand(&command, n.h.keys["clock"])
	head := n.agree("TS0")
	proposal := Proposal{Height: head.Height + 1, Previous: head.Hash, Command: command}
	for _, m := range n.members["TS0"][:3] {
		if _, err := m.replica.Prepare(proposal); err != nil {
			t.Fatal(err)
		}
	}
	n.restart()
	other := command
	other.ID = "conflicting-proposal"
	other.Tick = 2
	SignCommand(&other, n.h.keys["clock"])
	conflict := proposal
	conflict.Command = other
	if _, err := n.members["TS0"][0].replica.Prepare(conflict); err == nil {
		t.Fatal("restart lost durable vote lock")
	}
	if err := n.client.Recover(context.Background(), "TS0"); err != nil {
		t.Fatal(err)
	}
	s := n.agree("TS0")
	if s.Height != 1 || s.State.Clock != 1 || s.Prepared != nil {
		t.Fatal("prepared quorum was not recovered")
	}
	n.restart()
	if _, err := n.members["TS0"][0].replica.Prepare(conflict); err == nil {
		t.Fatal("historical conflicting proposal accepted")
	}
	if _, err := n.members["TS0"][0].replica.Prepare(proposal); err != nil {
		t.Fatal("identical historical proposal rejected", err)
	}
}

func TestClientRecoversQuorumAfterPartialPublication(t *testing.T) {
	n := replicaTestFixture(t)
	c := n.command(OpTick, nil, "clock")
	c.Tick = 1
	SignCommand(&c, n.h.keys["clock"])
	head := n.agree("MS0")
	proposal := Proposal{Height: 1, Previous: head.Hash, Command: c}
	cert, err := n.client.prepare(context.Background(), "MS0", proposal)
	if err != nil {
		t.Fatal(err)
	}
	n.members["MS0"][3].down.Store(true)
	final, publishErr := n.client.publish(context.Background(), "MS0", CommitRequest{Command: c, Certificate: cert})
	if publishErr == nil {
		t.Fatal("partial publication reported complete")
	}
	if err := VerifyCertificate(n.cfg, final); err != nil || len(final.Signatures) != 3 {
		t.Fatal("three persisted replicas did not supply final quorum", err)
	}
	if n.members["MS0"][3].replica.Snapshot().Height != 0 {
		t.Fatal("unreachable member unexpectedly committed")
	}
	// Unavailable members prevent completion, although the certificate has quorum.
	if err = n.client.Recover(context.Background(), "MS0"); err == nil {
		t.Fatal("recovery reported complete with absent member")
	}
	n.restart()
	n.members["MS0"][3].down.Store(false)
	if err = n.client.Recover(context.Background(), "MS0"); err != nil {
		t.Fatal(err)
	}
	recovered, err := n.client.publish(context.Background(), "MS0", *n.members["MS0"][0].replica.Snapshot().Latest)
	if err != nil || VerifyCertificate(n.cfg, recovered) != nil || len(recovered.Signatures) != 4 {
		t.Fatal("final certificate could not be recovered from durable preparation", err)
	}
	if s := n.agree("MS0"); s.Height != 1 || s.State.Clock != 1 || s.Prepared != nil {
		t.Fatal("behind replica did not catch up")
	}
	next := n.command(OpTick, nil, "clock")
	next.Tick = 2
	SignCommand(&next, n.h.keys["clock"])
	n.commit("MS0", next)
	n.restart()
	if n.agree("MS0").Height != 2 {
		t.Fatal("next proposal failed after recovery")
	}
}

func TestReplicaRejectsMalformedCertificatesAndWrongExecution(t *testing.T) {
	for _, kind := range []string{"repeated", "nonquorum", "unknown", "altered_event", "signed_wrong_event", "wrong_role", "wrong_command", "wrong_root", "wrong_phase", "wrong_signature_phase"} {
		t.Run(kind, func(t *testing.T) {
			n := replicaTestFixture(t)
			c := n.command(OpTick, nil, "clock")
			c.Tick = 1
			SignCommand(&c, n.h.keys["clock"])
			s := n.agree("TS0")
			proposal := Proposal{Height: 1, Previous: s.Hash, Command: c}
			cert, err := n.client.prepare(context.Background(), "TS0", proposal)
			if err != nil {
				t.Fatal(err)
			}
			sign := func() {
				cert.Signatures = nil
				for _, m := range n.cfg.Committees[cert.Entry.Domain].Members[:3] {
					cert.Signatures = append(cert.Signatures, SignPrepareEntry(cert.Entry, m.ID, n.h.members[cert.Entry.Domain][m.ID]))
				}
			}
			switch kind {
			case "repeated":
				cert.Signatures[2] = cert.Signatures[0]
			case "nonquorum":
				cert.Signatures = cert.Signatures[:2]
			case "unknown":
				cert.Signatures[2].Member = "unregistered"
			case "altered_event":
				cert.Entry.Event.Type = "paid"
			case "signed_wrong_event":
				cert.Entry.Event.Type = "paid"
				sign()
			case "wrong_role":
				cert.Entry.Domain = "MS0"
				sign()
			case "wrong_command":
				c.ID = "different"
				SignCommand(&c, n.h.keys["clock"])
			case "wrong_root":
				cert.Entry.StateRoot = "fabricated"
				sign()
			case "wrong_phase":
				cert.Phase = "final"
			case "wrong_signature_phase":
				cert.Signatures = nil
				for _, m := range n.cfg.Committees["TS0"].Members[:3] {
					cert.Signatures = append(cert.Signatures, SignEntry(cert.Entry, m.ID, n.h.members["TS0"][m.ID]))
				}
			}
			if err := n.members["TS0"][0].replica.Commit(CommitRequest{Command: c, Certificate: cert}); err == nil {
				t.Fatal("malformed certificate committed")
			}
			got := n.members["TS0"][0].replica.Snapshot()
			if got.Height != s.Height || got.Hash != s.Hash || got.State.Root() != s.State.Root() || got.Prepared == nil {
				t.Fatal("rejected commit mutated state or voting lock")
			}
		})
	}
}

func TestReplicaRejectsCorruptedDurableState(t *testing.T) {
	for _, kind := range []string{"balance", "height", "hash", "latest", "head_missing", "journal_missing", "journal_extra", "journal_command", "journal_certificate", "journal_event", "journal_phase", "prepared_missing_vote", "prepared_vote", "prepared_previous", "bucket_missing", "legacy_bucket", "empty_file", "truncated_file"} {
		t.Run(kind, func(t *testing.T) {
			h := fixture(t)
			path := filepath.Join(t.TempDir(), "replica.db")
			member := h.cfg.Committees["TS0"].Members[0]
			r, err := NewReplica(h.cfg, "TS0", member.ID, h.members["TS0"][member.ID], path)
			if err != nil {
				t.Fatal(err)
			}
			c := h.command(OpTick, nil, "clock")
			c.Tick = 1
			SignCommand(&c, h.keys["clock"])
			proposal := Proposal{Height: 1, Previous: r.Snapshot().Hash, Command: c}
			vote, err := r.Prepare(proposal)
			if err != nil {
				t.Fatal(err)
			}
			cert := Certificate{Phase: "prepare", Entry: vote.Entry}
			for _, m := range h.cfg.Committees["TS0"].Members[:3] {
				cert.Signatures = append(cert.Signatures, SignPrepareEntry(cert.Entry, m.ID, h.members["TS0"][m.ID]))
			}
			if err = r.Commit(CommitRequest{Command: c, Certificate: cert}); err != nil {
				t.Fatal(err)
			}
			c2 := h.command(OpTick, nil, "clock")
			c2.Tick = 2
			SignCommand(&c2, h.keys["clock"])
			if _, err = r.Prepare(Proposal{Height: 2, Previous: r.Snapshot().Hash, Command: c2}); err != nil {
				t.Fatal(err)
			}
			if err = r.Close(); err != nil {
				t.Fatal(err)
			}
			if kind == "empty_file" || kind == "truncated_file" {
				size := int64(0)
				if kind == "truncated_file" {
					size = 16
				}
				if err = os.Truncate(path, size); err != nil {
					t.Fatal(err)
				}
			} else {
				db, err := bolt.Open(path, 0600, nil)
				if err != nil {
					t.Fatal(err)
				}
				err = db.Update(func(tx *bolt.Tx) error {
					bucket := tx.Bucket(replicaBucket)
					if kind == "bucket_missing" {
						return tx.DeleteBucket(replicaBucket)
					}
					if kind == "legacy_bucket" {
						legacy, err := tx.CreateBucket([]byte("rfchain-replica-v1"))
						if err != nil {
							return err
						}
						if err = bucket.ForEach(func(key, value []byte) error { return legacy.Put(key, value) }); err != nil {
							return err
						}
						return tx.DeleteBucket(replicaBucket)
					}
					if kind == "head_missing" {
						return bucket.Delete(headKey)
					}
					if kind == "journal_missing" {
						return bucket.Delete(journalKey(1))
					}
					if kind == "journal_extra" {
						return bucket.Put(journalKey(3), bucket.Get(journalKey(1)))
					}
					if kind == "journal_command" || kind == "journal_certificate" || kind == "journal_event" || kind == "journal_phase" {
						var request CommitRequest
						if err := json.Unmarshal(bucket.Get(journalKey(1)), &request); err != nil {
							return err
						}
						if kind == "journal_command" {
							request.Command.Tick = 100
						} else if kind == "journal_certificate" {
							request.Certificate.Signatures = request.Certificate.Signatures[:1]
						} else if kind == "journal_phase" {
							request.Certificate.Phase = "final"
						} else {
							request.Certificate.Entry.Event.Type = "forged"
						}
						encoded, err := json.Marshal(request)
						if err != nil {
							return err
						}
						return bucket.Put(journalKey(1), encoded)
					}
					var head durableReplica
					if err := json.Unmarshal(bucket.Get(headKey), &head); err != nil {
						return err
					}
					switch kind {
					case "balance":
						head.State.Accounts["alice"] = "999999"
					case "height":
						head.Height = 2
					case "hash":
						head.Hash = "changed"
					case "latest":
						head.Latest = nil
					case "prepared_missing_vote":
						head.PreparedVote = nil
					case "prepared_vote":
						head.PreparedVote.Attestation.Signature = "00"
					case "prepared_previous":
						head.Prepared.Previous = "other"
					default:
						return fmt.Errorf("unhandled corruption %s", kind)
					}
					return putHead(bucket, head)
				})
				if closeErr := db.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			opened, err := NewReplica(h.cfg, "TS0", member.ID, h.members["TS0"][member.ID], path)
			if err == nil {
				opened.Close()
				t.Fatal("corrupt database restored")
			}
		})
	}
}

func TestReplicaHTTPRejectsInvalidRequestAndSnapshotMutation(t *testing.T) {
	n := replicaTestFixture(t)
	m := n.members["TS0"][0]
	for _, body := range []string{`{"unknown":true}`, `{} {}`, `{"height":"x"}`} {
		response, err := http.Post(m.server.URL+"/prepare", "application/json", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid JSON status %d", response.StatusCode)
		}
	}
	s := m.replica.Snapshot()
	s.State.Accounts["alice"] = "0"
	s.State.Domain = "other"
	if got := m.replica.Snapshot(); got.State.Accounts["alice"] != "1000" || got.State.Domain != "TS0" {
		t.Fatal("snapshot exposed mutable replica state")
	}
}

func TestReplicaInputsAndReturnedVotesAreIndependent(t *testing.T) {
	h := fixture(t)
	member := h.cfg.Committees["TS0"].Members[0]
	path := filepath.Join(t.TempDir(), "replica.db")
	r, err := NewReplica(h.cfg, "TS0", member.ID, h.members["TS0"][member.ID], path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := &PaymentTerms{ID: "input-isolation", Source: "TS0", Destination: "TS0", Sender: "alice", Recipient: "mallory", Value: "1", Nonce: 0}
	c := h.command(OpTransfer, p, "alice")
	SignCommand(&c, h.keys["alice"])
	vote, err := r.Prepare(Proposal{Height: 1, Previous: r.Snapshot().Hash, Command: c})
	if err != nil {
		t.Fatal(err)
	}
	p.Value = "999"
	vote.Entry.Event.Payment.Value = "888"
	s := r.Snapshot()
	if s.Prepared.Command.Payment.Value != "1" || s.PreparedVote.Entry.Event.Payment.Value != "1" {
		t.Fatal("caller mutation changed durable voting lock")
	}
	cert := Certificate{Phase: "prepare", Entry: s.PreparedVote.Entry}
	for _, m := range h.cfg.Committees["TS0"].Members[:3] {
		cert.Signatures = append(cert.Signatures, SignPrepareEntry(cert.Entry, m.ID, h.members["TS0"][m.ID]))
	}
	request := CommitRequest{Command: s.Prepared.Command, Certificate: cert}
	if err = r.Commit(request); err != nil {
		t.Fatal(err)
	}
	request.Command.Payment.Value = "777"
	request.Certificate.Entry.Event.Payment.Value = "666"
	request.Certificate.Signatures[0].Signature = "00"
	s = r.Snapshot()
	if s.Latest.Command.Payment.Value != "1" || s.Latest.Certificate.Entry.Event.Payment.Value != "1" || s.State.Accounts["mallory"] != "1" {
		t.Fatal("caller mutation changed committed data")
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewReplica(h.cfg, "TS0", member.ID, h.members["TS0"][member.ID], path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.Snapshot().Hash != s.Hash {
		t.Fatal("input mutation corrupted persistent journal")
	}
}

func TestReplicaDatabaseWriteFailureDoesNotPublishVoteOrState(t *testing.T) {
	for _, operation := range []string{"prepare", "commit", "final_vote"} {
		t.Run(operation, func(t *testing.T) {
			h := fixture(t)
			member := h.cfg.Committees["TS0"].Members[0]
			path := filepath.Join(t.TempDir(), "replica.db")
			r, err := NewReplica(h.cfg, "TS0", member.ID, h.members["TS0"][member.ID], path)
			if err != nil {
				t.Fatal(err)
			}
			before := r.Snapshot()
			c := h.command(OpTick, nil, "clock")
			c.Tick = 1
			SignCommand(&c, h.keys["clock"])
			next, event, err := before.State.Apply(h.cfg, c)
			if err != nil {
				t.Fatal(err)
			}
			entry := Entry{Network: h.cfg.Network, Domain: "TS0", Height: 1, Previous: before.Hash, CommandHash: CommandHash(c), StateRoot: next.Root(), Event: event}
			cert := Certificate{Phase: "prepare", Entry: entry}
			for _, m := range h.cfg.Committees["TS0"].Members[:3] {
				cert.Signatures = append(cert.Signatures, SignPrepareEntry(entry, m.ID, h.members["TS0"][m.ID]))
			}
			// Simulate a permanently failed backing store while leaving the adapter's
			// in-memory open flag untouched, so the actual transaction error is tested.
			if err = r.db.Close(); err != nil {
				t.Fatal(err)
			}
			if operation == "prepare" {
				vote, err := r.Prepare(Proposal{Height: 1, Previous: before.Hash, Command: c})
				if err == nil || vote.Attestation.Signature != "" {
					t.Fatal("failed persistence returned a vote")
				}
			} else if operation == "final_vote" {
				vote, err := r.FinalVote(CommitRequest{Command: c, Certificate: cert})
				if err == nil || vote.Attestation.Signature != "" {
					t.Fatal("failed durable execution returned final attestation")
				}
			} else if err = r.Commit(CommitRequest{Command: c, Certificate: cert}); err == nil {
				t.Fatal("failed persistence reported commit")
			}
			after := r.Snapshot()
			if after.Height != before.Height || after.Hash != before.Hash || after.State.Root() != before.State.Root() || after.Prepared != nil {
				t.Fatal("write failure changed in-memory state")
			}
			_ = r.Close()
			reopened, err := NewReplica(h.cfg, "TS0", member.ID, h.members["TS0"][member.ID], path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if reopened.Snapshot().Hash != before.Hash {
				t.Fatal("failed transaction changed durable state")
			}
		})
	}
}

func TestReplicaRejectsMalformedPrivateKeyAndRetainsOwnConfiguration(t *testing.T) {
	h := fixture(t)
	member := h.cfg.Committees["TS0"].Members[0]
	key := h.members["TS0"][member.ID]
	malformed := append(ed25519.PrivateKey(nil), key...)
	malformed[0] ^= 1
	if r, err := NewReplica(h.cfg, "TS0", member.ID, malformed, filepath.Join(t.TempDir(), "invalid.db")); err == nil {
		r.Close()
		t.Fatal("malformed private key accepted")
	}
	r, err := NewReplica(h.cfg, "TS0", member.ID, key, filepath.Join(t.TempDir(), "replica.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h.cfg.Genesis["TS0"]["alice"] = "0"
	h.cfg.AccountKeys["clock"] = "invalid"
	c := h.command(OpTick, nil, "clock")
	c.Tick = 1
	SignCommand(&c, h.keys["clock"])
	if _, err = r.Prepare(Proposal{Height: 1, Previous: r.Snapshot().Hash, Command: c}); err != nil {
		t.Fatal("caller changed replica configuration", err)
	}
	if r.Snapshot().State.Accounts["alice"] != "1000" {
		t.Fatal("caller changed replica genesis state")
	}
}

func TestReplicaPreparedSourceCannotArmDestinationBeforeDurableDebit(t *testing.T) {
	n := replicaTestFixture(t)
	fund := n.command(OpFund, nil, "broker")
	fund.BrokerID = "broker"
	fund.Liquid = "200"
	SignCommand(&fund, n.h.keys["broker"])
	funded := n.commit("TS0", fund)
	registration := n.command(OpRegister, nil, "broker", funded)
	registration.BrokerID = "broker"
	SignCommand(&registration, n.h.keys["broker"])
	n.commit("MS0", registration)
	p := terms("prepare-is-not-payment", "70", 0)
	reservation := n.commit("MS0", n.command(OpReserve, p, "alice"))
	sourceCommand := n.command(OpSourcePay, p, "alice", reservation)
	head := n.agree("TS0")
	proposal := Proposal{Height: head.Height + 1, Previous: head.Hash, Command: sourceCommand}
	prepared, err := n.client.prepare(context.Background(), "TS0", proposal)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPrepareCertificate(n.cfg, prepared); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCertificate(n.cfg, prepared); err == nil {
		t.Fatal("prepare quorum accepted as executed payment")
	}
	relabelled := prepared
	relabelled.Phase = "final"
	if err := VerifyCertificate(n.cfg, relabelled); err == nil {
		t.Fatal("prepare signatures accepted after phase relabelling")
	}
	for _, m := range n.members["TS0"] {
		s := m.replica.Snapshot()
		if s.Height != head.Height || s.State.Accounts["alice"] != "1000" || s.State.Payments[p.ID].Status != "" {
			t.Fatal("prepare changed actual source ledger")
		}
	}
	beforeDestination := n.agree("TS1")
	for _, proof := range []Certificate{prepared, relabelled} {
		arm := n.command(OpArm, p, "", proof)
		if _, err := n.client.Commit(context.Background(), "TS1", arm); err == nil {
			t.Fatal("destination armed from unexecuted source proof")
		}
		if n.agree("TS1").State.Root() != beforeDestination.State.Root() {
			t.Fatal("rejected prepare proof mutated destination state")
		}
	}
	// Three actual durable executions now produce a usable final receipt. The
	// fourth publication still must be recovered before the next source command.
	n.members["TS0"][3].down.Store(true)
	final, err := n.client.publish(context.Background(), "TS0", CommitRequest{Command: sourceCommand, Certificate: prepared})
	if err == nil {
		t.Fatal("absent fourth member reported complete publication")
	}
	if VerifyCertificate(n.cfg, final) != nil || len(final.Signatures) != 3 {
		t.Fatal("durably executed source did not supply finality quorum")
	}
	for _, m := range n.members["TS0"][:3] {
		if m.replica.Snapshot().State.Accounts["alice"] != "930" {
			t.Fatal("final receipt preceded sender debit")
		}
	}
	n.commit("TS1", n.command(OpArm, p, "", final))
	if n.agree("TS1").State.Payments[p.ID].Status != "armed" {
		t.Fatal("actual final receipt did not arm destination")
	}
	n.restart()
	n.members["TS0"][3].down.Store(false)
	if err = n.client.Recover(context.Background(), "TS0"); err != nil {
		t.Fatal(err)
	}
	n.total("1400")
}

func TestClientRequiresQuorumOfActualDurableFinalReceipts(t *testing.T) {
	n := replicaTestFixture(t)
	c := n.command(OpTick, nil, "clock")
	c.Tick = 1
	SignCommand(&c, n.h.keys["clock"])
	head := n.agree("MS0")
	prepare, err := n.client.prepare(context.Background(), "MS0", Proposal{Height: 1, Previous: head.Hash, Command: c})
	if err != nil {
		t.Fatal(err)
	}
	n.members["MS0"][2].down.Store(true)
	n.members["MS0"][3].down.Store(true)
	final, err := n.client.publish(context.Background(), "MS0", CommitRequest{Command: c, Certificate: prepare})
	if err == nil || VerifyCertificate(n.cfg, final) == nil || final.Phase != "" {
		t.Fatal("two durable receipts produced finality certificate")
	}
	for i, m := range n.members["MS0"] {
		want := uint64(0)
		if i < 2 {
			want = 1
		}
		if m.replica.Snapshot().Height != want {
			t.Fatal("publication outage changed unexpected ledger")
		}
	}
	n.restart()
	n.members["MS0"][2].down.Store(false)
	n.members["MS0"][3].down.Store(false)
	if err = n.client.Recover(context.Background(), "MS0"); err != nil {
		t.Fatal(err)
	}
	final, err = n.client.publish(context.Background(), "MS0", *n.agree("MS0").Latest)
	if err != nil || VerifyCertificate(n.cfg, final) != nil || len(final.Signatures) != 4 {
		t.Fatal("recovery did not obtain durable final quorum", err)
	}
}
