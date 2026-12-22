package main

import (
	"blockEmulator/rfchain"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func csvRow(sender, recipient, value string) string {
	return fmt.Sprintf(",,,0x%s,0x%s,,0,0,%s\n", sender, recipient, value)
}
func TestWorkloadPrefixMappingAndWholeFileDigest(t *testing.T) {
	even := strings.Repeat("0", 39) + "2"
	odd := strings.Repeat("0", 39) + "3"
	another := strings.Repeat("0", 39) + "4"
	data := csvRow(even, even, "1") + csvRow(even, odd, "0") + csvRow(even, odd, "1000000000000000000000000000000000000000") + csvRow(even, another, "7")
	path := filepath.Join(t.TempDir(), "input.csv")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	inputs, digest, err := readWorkload(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(data))
	if digest != hex.EncodeToString(want[:]) {
		t.Fatal("digest does not cover entire dataset")
	}
	if len(inputs) != 1 || inputs[0].Row != 3 || inputs[0].Source != "TS0" || inputs[0].Destination != "TS1" || inputs[0].Value != "1000000000000000000000000000000000000000" {
		t.Fatalf("wrong accepted prefix: %+v", inputs)
	}
	inputs, _, err = readWorkload(path, 2)
	if err != nil || inputs[1].Source != inputs[1].Destination {
		t.Fatal("direct mapping failed", err)
	}
	if _, _, err = readWorkload(path, 3); err == nil {
		t.Fatal("short dataset accepted")
	}
}
func TestWorkloadRejectsMalformedMoneyAndAddresses(t *testing.T) {
	a := strings.Repeat("0", 39) + "2"
	b := strings.Repeat("0", 39) + "3"
	for _, value := range []string{"-1", "01", "1.0", "not-money"} {
		t.Run(value, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input.csv")
			if err := os.WriteFile(path, []byte(csvRow(a, b, value)), 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := readWorkload(path, 1); err == nil {
				t.Fatal("invalid money accepted")
			}
		})
	}
	if _, err := addressShard(strings.Repeat("g", 40)); err == nil {
		t.Fatal("nonhex address accepted")
	}
	if _, err := addressShard("3"); err == nil {
		t.Fatal("short address accepted")
	}
}

// This exercises CLI orchestration against twelve separate HTTP replica
// handlers and durable databases; the project launcher additionally runs twelve
// operating-system processes and performs a hard-stop/restart inspection.
func startTestNetwork(t *testing.T, run string) {
	t.Helper()
	cfg, _, _, err := loadRun(run)
	if err != nil {
		t.Fatal(err)
	}
	servers := []*httptest.Server{}
	replicas := []*rfchain.Replica{}
	delegates := map[string]http.Handler{}
	var delegateLock sync.RWMutex
	for _, domain := range domains {
		committee := cfg.Committees[domain]
		for i, m := range committee.Members {
			memberID := m.ID
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				delegateLock.RLock()
				handler := delegates[memberID]
				delegateLock.RUnlock()
				if handler == nil {
					http.Error(w, "starting", 503)
					return
				}
				handler.ServeHTTP(w, r)
			}))
			servers = append(servers, server)
			committee.Members[i].URL = server.URL
		}
		cfg.Committees[domain] = committee
	}
	for _, id := range brokerIDs {
		brokerID := id
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			delegateLock.RLock()
			handler := delegates[brokerID]
			delegateLock.RUnlock()
			if handler == nil {
				http.Error(w, "starting", 503)
				return
			}
			handler.ServeHTTP(w, r)
		}))
		servers = append(servers, server)
		cfg.BrokerURLs[id] = server.URL
	}
	for _, domain := range domains {
		for _, m := range cfg.Committees[domain].Members {
			key, err := loadOwnedKey(run, "members", m.ID)
			if err != nil {
				t.Fatal(err)
			}
			replica, err := rfchain.NewReplica(cfg, domain, m.ID, key, filepath.Join(run, "data", m.ID+".db"))
			if err != nil {
				t.Fatal(err)
			}
			replicas = append(replicas, replica)
			delegateLock.Lock()
			delegates[m.ID] = replica.Handler()
			delegateLock.Unlock()
		}
	}
	for _, id := range brokerIDs {
		key, err := loadOwnedKey(run, "brokers", id)
		if err != nil {
			t.Fatal(err)
		}
		broker, err := newBrokerService(cfg, id, key)
		if err != nil {
			t.Fatal(err)
		}
		delegateLock.Lock()
		delegates[id] = broker.Handler()
		delegateLock.Unlock()
	}
	if err = writeJSON(filepath.Join(run, "config.json"), cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, server := range servers {
			server.Close()
		}
		for _, replica := range replicas {
			_ = replica.Close()
		}
	})
}
func TestCLIEndToEndDemoAndInspection(t *testing.T) {
	run := filepath.Join(t.TempDir(), "demo")
	if err := initRun([]string{"--run", run}); err != nil {
		t.Fatal(err)
	}
	cfg, keys, manifest, err := loadRun(run)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Committees) != 3 || len(keys.Members) != 0 {
		t.Fatal("incorrect committee topology")
	}
	total, err := initialTotal(cfg)
	if err != nil || total != newNineGenesis() || manifest.GenesisTotal != total {
		t.Fatal("incorrect explicit genesis total", total, err)
	}
	for id, keyHex := range keys.Actors {
		key, err := decodeKey(keyHex)
		if err != nil || hex.EncodeToString(key.Public().(ed25519.PublicKey)) != cfg.AccountKeys[id] {
			t.Fatalf("actor key mismatch %s", id)
		}
	}
	startTestNetwork(t, run)
	if err = demo([]string{"--run", run}); err != nil {
		t.Fatal(err)
	}
	var report runReport
	if err = readJSON(filepath.Join(run, "report.json"), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Passed || report.Inputs != 5 || report.Ordinary != 1 || report.Compensated != 3 || report.Cancelled != 1 || report.Replays < 10 || report.Rejections < 5 {
		t.Fatalf("incomplete demo: %+v", report)
	}
	if err = inspect([]string{"--run", run}); err != nil {
		t.Fatal(err)
	}
	if err = initRun([]string{"--run", run}); err == nil {
		t.Fatal("init overwrote existing run")
	}
}
func newNineGenesis() string {
	sum := "0"
	for i := 0; i < 9; i++ {
		sum = delta(sum, genesisBalance, true)
	}
	return sum
}
func TestCLIWorkloadCompletesOriginalParents(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "replay")
	dataset := filepath.Join(dir, "input.csv")
	a := strings.Repeat("0", 39) + "2"
	b := strings.Repeat("0", 39) + "3"
	c := strings.Repeat("0", 39) + "4"
	d := strings.Repeat("0", 39) + "5"
	data := csvRow(a, b, "17") + csvRow(a, c, "23") + csvRow(b, a, "9") + csvRow(c, d, "31")
	if err := os.WriteFile(dataset, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := initRun([]string{"--run", run, "--dataset", dataset, "--count", "4"}); err != nil {
		t.Fatal(err)
	}
	startTestNetwork(t, run)
	if err := replayWorkload([]string{"--run", run, "--dataset", dataset, "--count", "4", "--fault-rate", "100", "--seed", "7"}); err != nil {
		t.Fatal(err)
	}
	var report runReport
	if err := readJSON(filepath.Join(run, "report.json"), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Passed || report.Direct != 1 || report.Compensated != 3 || report.Cross != 3 || report.Inputs != 4 {
		b, _ := json.Marshal(report)
		t.Fatalf("original-parent completion wrong: %s", b)
	}
}

func TestCLIExhaustedReputationRefusesAdmissionAndContinuesDirectInputs(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "replay")
	dataset := filepath.Join(dir, "input.csv")
	a := strings.Repeat("0", 39) + "2"
	b := strings.Repeat("0", 39) + "3"
	c := strings.Repeat("0", 39) + "4"
	data := strings.Repeat(csvRow(a, b, "17"), 5) + csvRow(a, c, "23")
	if err := os.WriteFile(dataset, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := initRun([]string{"--run", run, "--dataset", dataset, "--count", "6"}); err != nil {
		t.Fatal(err)
	}
	cfg, _, _, err := loadRun(run)
	if err != nil {
		t.Fatal(err)
	}
	cfg.InitialReputation = 60
	if err = writeJSON(filepath.Join(run, "config.json"), cfg); err != nil {
		t.Fatal(err)
	}
	startTestNetwork(t, run)
	if err = replayWorkload([]string{"--run", run, "--dataset", dataset, "--count", "6", "--fault-rate", "100", "--seed", "7"}); err != nil {
		t.Fatal(err)
	}
	var report runReport
	if err = readJSON(filepath.Join(run, "report.json"), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Passed || report.Inputs != 6 || report.Compensated != 3 || report.Cross != 3 || report.Unavailable != 2 || report.Direct != 1 || !report.Checks["all_original_inputs_accounted"] || !report.Checks["all_source_committed_settled"] {
		t.Fatalf("incorrect unavailability accounting: %+v", report)
	}
	for _, broker := range report.Brokers {
		if broker.Reputation != 55 {
			t.Fatalf("admission bypassed threshold: %+v", broker)
		}
	}
	for _, parent := range report.Cases[3:5] {
		if parent.Mode != "unavailable" || parent.Terminal != "unavailable" || parent.Terms.Broker != "" || parent.SourceCertificate != nil || parent.DestinationCertificate != nil || parent.ManagerCertificate == nil || parent.ManagerCertificate.Entry.Event.Type != "unavailable" || !parent.Checks["nonce_unchanged"] {
			t.Fatalf("uncertified or financially active denial: %+v", parent)
		}
	}
}
