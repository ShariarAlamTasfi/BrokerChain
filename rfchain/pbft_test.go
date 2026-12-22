package rfchain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type livePBFTMember struct {
	mu      sync.RWMutex
	replica *Replica
	server  *httptest.Server
	down    atomic.Bool
	path    string
}

func pbftNetworkFixture(t *testing.T, batchCapacity ...int) (*harness, []*livePBFTMember, *Client) {
	t.Helper()
	h := fixture(t)
	h.cfg.Consensus = "pbft-v3"
	if len(batchCapacity) != 0 {
		h.cfg.BatchCapacity = batchCapacity[0]
	}
	members := []*livePBFTMember{}
	committee := h.cfg.Committees["MS0"]
	for i, m := range committee.Members {
		node := &livePBFTMember{path: filepath.Join(t.TempDir(), m.ID+".db")}
		node.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			node.mu.RLock()
			defer node.mu.RUnlock()
			if node.down.Load() || node.replica == nil {
				writeJSON(w, 503, map[string]string{"error": "transport outage"})
				return
			}
			node.replica.Handler().ServeHTTP(w, r)
		}))
		committee.Members[i].URL = node.server.URL
		members = append(members, node)
	}
	h.cfg.Committees["MS0"] = committee
	for i, m := range committee.Members {
		r, err := NewReplica(h.cfg, "MS0", m.ID, h.members["MS0"][m.ID], members[i].path)
		if err != nil {
			t.Fatal(err)
		}
		members[i].replica = r
	}
	t.Cleanup(func() {
		for _, m := range members {
			m.down.Store(true)
			m.server.Close()
		}
		for _, m := range members {
			_ = m.replica.Close()
		}
	})
	client := NewClient(h.cfg)
	client.HTTPClient.Timeout = 12 * time.Second
	return h, members, client
}
func pbftTick(h *harness, id string, tick uint64) Command {
	c := Command{Type: OpTick, ID: id, Actor: "clock"}
	SignCommand(&c, h.keys["clock"])
	return c
}
func TestPBFTActualPeerConsensusAndHistoricalReplay(t *testing.T) {
	h, members, client := pbftNetworkFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := pbftTick(h, "peer-consensus", 1)
	cert, err := client.Commit(ctx, "MS0", c)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyCertificate(h.cfg, cert) != nil || cert.PBFT == nil || len(cert.PBFT.Commits) < 3 || len(cert.Signatures) < 3 {
		t.Fatal("missing actual PBFT finality")
	}
	again, err := client.Commit(ctx, "MS0", c)
	if err != nil || BlockHeaderHash(again.Block.Header) != BlockHeaderHash(cert.Block.Header) {
		t.Fatal("replay changed committed block", err)
	}
	for _, m := range members {
		s := m.replica.Snapshot()
		if s.Height != 1 || s.State.Clock != cert.Entry.Timestamp {
			t.Fatal("peer execution differs")
		}
		if _, err = m.replica.Prepare(Proposal{}); err == nil {
			t.Fatal("legacy prepare bypass accepted")
		}
	}
}
func TestPBFTOneSilentFollowerAndPrimaryViewChange(t *testing.T) {
	h, members, client := pbftNetworkFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	members[3].down.Store(true)
	cert, err := client.Commit(ctx, "MS0", pbftTick(h, "one-silent-follower", 1))
	if err != nil || len(cert.Signatures) != 3 {
		t.Fatal("three replicas failed to progress", err)
	}
	members[3].down.Store(false)
	deadline := time.Now().Add(5 * time.Second)
	for members[3].replica.Snapshot().Height != 1 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if members[3].replica.Snapshot().Height != 1 {
		t.Fatal("lagging follower did not catch up")
	}
	members[0].down.Store(true)
	cert, err = client.Commit(ctx, "MS0", pbftTick(h, "silent-primary", 2))
	if err != nil {
		t.Fatal(err)
	}
	if cert.PBFT.Prepared.PrePrepare.Vote.View == 0 || cert.PBFT.Prepared.PrePrepare.Vote.Member == h.cfg.Committees["MS0"].Members[0].ID {
		t.Fatal("silent primary was not replaced")
	}
}
func TestPBFTRejectsForgedDuplicateAndWrongStageEvidence(t *testing.T) {
	h, _, client := pbftNetworkFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cert, err := client.Commit(ctx, "MS0", pbftTick(h, "proof-mutations", 1))
	if err != nil {
		t.Fatal(err)
	}
	d := clonePBFT(*cert.PBFT)
	d.Commits[0].Signature = "00"
	if VerifyPBFTDecision(h.cfg, d) == nil {
		t.Fatal("forged commit accepted")
	}
	d = clonePBFT(*cert.PBFT)
	d.Commits[1] = d.Commits[0]
	if VerifyPBFTDecision(h.cfg, d) == nil {
		t.Fatal("duplicate commit accepted")
	}
	d = clonePBFT(*cert.PBFT)
	d.Commits = d.Prepared.Prepares
	if VerifyPBFTDecision(h.cfg, d) == nil {
		t.Fatal("prepare votes treated as commit")
	}
	d = clonePBFT(*cert.PBFT)
	d.Prepared.PrePrepare.Value.Proposal.Timestamp++
	if VerifyPBFTDecision(h.cfg, d) == nil {
		t.Fatal("altered consensus timestamp accepted")
	}
}
