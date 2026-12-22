package main

import (
	"blockEmulator/rfchain"
	"math"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func benchmarkPlanningFixture() *benchmarkDriver {
	cfg := rfchain.Config{Manager: "MS0", MinimumReputation: 60, Reward: 1, Penalty: 5, TimeoutTicks: 3000}
	manager := rfchain.NewState(cfg, "MS0")
	manager.Brokers["broker-a"] = rfchain.Broker{ID: "broker-a", Deposit: "10", Held: "0", Liquid: "10", Reputation: 100}
	return &benchmarkDriver{e: &experiment{cfg: cfg}, manager: manager, nonces: map[string]map[string]uint64{"TS0": {}, "TS1": {}}, settings: benchmarkSettings{faultBrokers: map[string]bool{}}, summary: &BenchmarkSummary{}, rng: rand.New(rand.NewSource(42))}
}

func TestBenchmarkPlansNonceOrderAndSafeAdmission(t *testing.T) {
	driver := benchmarkPlanningFixture()
	inputs := []workloadInput{
		{Sender: "alice", Recipient: "bob", Source: "TS0", Destination: "TS0", Value: "1"},
		{Sender: "alice", Recipient: "carol", Source: "TS0", Destination: "TS1", Value: "6"},
		{Sender: "alice", Recipient: "carol", Source: "TS0", Destination: "TS1", Value: "6"},
		{Sender: "alice", Recipient: "bob", Source: "TS0", Destination: "TS0", Value: "1"},
	}
	payments, err := driver.planWave(inputs, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []uint64{0, 1, 2, 2} {
		if payments[i].result.Terms.Nonce != want {
			t.Fatalf("input %d nonce got %d want %d", i, payments[i].result.Terms.Nonce, want)
		}
	}
	if payments[2].result.Mode != "unavailable" || payments[2].result.Terms.Broker != "" {
		t.Fatal("insufficient collateral must produce an unselected admission refusal")
	}
	if driver.nonces["TS0"]["alice"] != 3 || driver.manager.Brokers["broker-a"].Held != "6" {
		t.Fatal("refusal consumed a nonce or additional collateral")
	}
	if payments[0].result.Mode != "direct" || payments[1].result.Mode != "honest" || payments[3].result.ID != "csv-parent-000004" {
		t.Fatal("mixed direct/cross input ordering changed")
	}
	// Once confirmed settlement releases the hold, planning can admit another
	// cross payment. A refused nonce was never reserved in the source ledger.
	b := driver.manager.Brokers["broker-a"]
	b.Held = "0"
	driver.manager.Brokers[b.ID] = b
	next, err := driver.planWave(inputs[1:2], 4, time.Now())
	if err != nil || next[0].result.Terms.Nonce != 3 || next[0].result.Mode != "honest" {
		t.Fatal("later admission cannot reuse source's next unspent nonce")
	}
}

func TestBenchmarkFixedMaliciousIdentityDoesNotRandomizeHonestBrokers(t *testing.T) {
	driver := benchmarkPlanningFixture()
	driver.settings.faultRate = 100
	driver.settings.faultBrokers = map[string]bool{"broker-b": true}
	input := []workloadInput{{Sender: "alice", Recipient: "carol", Source: "TS0", Destination: "TS1", Value: "1"}}
	payments, err := driver.planWave(input, 0, time.Now())
	if err != nil || payments[0].result.Mode != "honest" || driver.summary.MaliciousAttempts != 0 {
		t.Fatal("fixed identity mode applied legacy random fault probability to healthy broker")
	}
	driver = benchmarkPlanningFixture()
	driver.settings.faultBrokers["broker-a"] = true
	payments, err = driver.planWave(input, 0, time.Now())
	if err != nil || payments[0].result.Mode == "honest" || driver.summary.MaliciousAttempts != 1 {
		t.Fatal("fixed malicious broker did not attempt a fault")
	}
	broker := driver.manager.Brokers["broker-a"]
	broker.Reputation = 59
	driver.manager.Brokers[broker.ID] = broker
	payments, err = driver.planWave(input, 1, time.Now())
	if err != nil || payments[0].result.Mode != "unavailable" || driver.summary.MaliciousAttempts != 1 {
		t.Fatal("below-threshold broker was admitted or refusal counted as malicious attempt")
	}
}

func benchmarkAuditFixture(t *testing.T) (rfchain.Config, map[string]*rfchain.State, map[string]*rfchain.State, []caseResult) {
	t.Helper()
	cfg := rfchain.Config{Manager: "MS0", Reward: 1, Penalty: 5, TimeoutTicks: 3000}
	before := map[string]*rfchain.State{}
	for _, domain := range []string{"TS0", "TS1", "MS0"} {
		before[domain] = rfchain.NewState(cfg, domain)
	}
	before["TS0"].Accounts = map[string]string{"alice": "100", "bob": "0", "broker-a": "0"}
	before["TS1"].Accounts = map[string]string{"carol": "0", "broker-a": "100"}
	before["MS0"].Brokers["broker-a"] = rfchain.Broker{ID: "broker-a", Deposit: "100", Held: "0", Liquid: "100", Reputation: 100}
	after, err := benchmarkCloneStates(before)
	if err != nil {
		t.Fatal(err)
	}
	direct := rfchain.PaymentTerms{ID: "p1", Source: "TS0", Destination: "TS0", Sender: "alice", Recipient: "bob", Value: "2", Nonce: 0}
	normal := rfchain.PaymentTerms{ID: "p2", Source: "TS0", Destination: "TS1", Sender: "alice", Recipient: "carol", Broker: "broker-a", Value: "3", Nonce: 1}
	compensated := normal
	compensated.ID, compensated.Value, compensated.Nonce = "p3", "4", 2
	denied := normal
	denied.ID, denied.Broker, denied.Value, denied.Nonce = "p4", "", "101", 3
	normalEvent := rfchain.Event{Type: "paid", ID: normal.ID, Payment: &normal, Deadline: 5000, TimeoutTicks: 3000}
	compensatedEvent := rfchain.Event{Type: "closed", ID: compensated.ID, Payment: &compensated, Deadline: 5000, TimeoutTicks: 3000, Reason: "wrong_value"}
	cases := []caseResult{
		{ID: direct.ID, Value: direct.Value, Terms: direct, Terminal: "direct"},
		{ID: normal.ID, Value: normal.Value, Terms: normal, Terminal: "normal", DestinationCertificate: &rfchain.Certificate{Entry: rfchain.Entry{Event: normalEvent}}},
		{ID: compensated.ID, Value: compensated.Value, Terms: compensated, Terminal: "compensated", DestinationCertificate: &rfchain.Certificate{Entry: rfchain.Entry{Event: compensatedEvent}}, CompensationCertificate: &rfchain.Certificate{}, AckCertificate: &rfchain.Certificate{}},
		{ID: denied.ID, Value: denied.Value, Terms: denied, Terminal: "unavailable"},
	}
	after["TS0"].Accounts["alice"], after["TS0"].Accounts["bob"], after["TS0"].Accounts["broker-a"] = "91", "2", "7"
	after["TS0"].Nonces["alice"] = 3
	after["TS1"].Accounts["carol"], after["TS1"].Accounts["broker-a"] = "7", "97"
	after["TS0"].Payments[direct.ID] = rfchain.PaymentRecord{Terms: direct, Status: "transferred"}
	for _, p := range []rfchain.PaymentTerms{normal, compensated} {
		after["TS0"].Payments[p.ID] = rfchain.PaymentRecord{Terms: p, Status: "source_paid"}
		after["MS0"].NonceClaims[rfchain.Hash([]interface{}{p.Source, p.Sender, p.Nonce})] = p.ID
	}
	record := rfchain.PaymentRecord{Terms: normal, Status: "paid", Deadline: 5000, TimeoutTicks: 3000, ArmedAt: 2000}
	after["TS1"].Payments[normal.ID] = record
	record.Status = "finished"
	after["MS0"].Payments[normal.ID] = record
	record.Terms, record.Status, record.Reason = compensated, "compensated", "wrong_value"
	after["TS1"].Payments[compensated.ID] = record
	record.Status = "acked"
	after["MS0"].Payments[compensated.ID] = record
	after["MS0"].Payments[denied.ID] = rfchain.PaymentRecord{Terms: denied, Status: "unavailable"}
	after["MS0"].Outbox[compensated.ID] = rfchain.Obligation{Payment: compensated, Value: compensated.Value, Acked: true}
	b := after["MS0"].Brokers["broker-a"]
	b.Deposit, b.Reputation = "96", 96
	after["MS0"].Brokers[b.ID] = b
	return cfg, before, after, cases
}

func TestBenchmarkAggregateAuditDetectsMoneyAndSettlementDefects(t *testing.T) {
	cfg, before, after, cases := benchmarkAuditFixture(t)
	if err := benchmarkAudit(cfg, before, after, cases); err != nil {
		t.Fatal(err)
	}
	controls := []struct {
		name   string
		mutate func(map[string]*rfchain.State)
	}{
		{"double recipient credit", func(s map[string]*rfchain.State) { s["TS1"].Accounts["carol"] = "11" }},
		{"missing source debit", func(s map[string]*rfchain.State) { s["TS0"].Accounts["alice"] = "95" }},
		{"refusal consumed nonce", func(s map[string]*rfchain.State) { s["TS0"].Nonces["alice"] = 4 }},
		{"unreleased hold", func(s map[string]*rfchain.State) {
			b := s["MS0"].Brokers["broker-a"]
			b.Held = "4"
			s["MS0"].Brokers[b.ID] = b
		}},
		{"missing collateral consumption", func(s map[string]*rfchain.State) {
			b := s["MS0"].Brokers["broker-a"]
			b.Deposit = "100"
			s["MS0"].Brokers[b.ID] = b
		}},
		{"duplicate reputation reward", func(s map[string]*rfchain.State) {
			b := s["MS0"].Brokers["broker-a"]
			b.Reputation++
			s["MS0"].Brokers[b.ID] = b
		}},
		{"missing ack", func(s map[string]*rfchain.State) {
			o := s["MS0"].Outbox["p3"]
			o.Acked = false
			s["MS0"].Outbox["p3"] = o
		}},
		{"missing nonce claim", func(s map[string]*rfchain.State) {
			for id := range s["MS0"].NonceClaims {
				delete(s["MS0"].NonceClaims, id)
				break
			}
		}},
		{"unpaid destination record", func(s map[string]*rfchain.State) {
			r := s["TS1"].Payments["p3"]
			r.Status = "closed"
			s["TS1"].Payments["p3"] = r
		}},
	}
	for _, control := range controls {
		t.Run(control.name, func(t *testing.T) {
			changed, err := benchmarkCloneStates(after)
			if err != nil {
				t.Fatal(err)
			}
			control.mutate(changed)
			if err = benchmarkAudit(cfg, before, changed, cases); err == nil || !strings.Contains(err.Error(), "audit failed") {
				t.Fatalf("invalid financial/settlement state accepted: %v", err)
			}
		})
	}
}

func TestBenchmarkLatencyPercentilesInterpolate(t *testing.T) {
	if got := benchmarkPercentile([]float64{4, 1, 3, 2}, .95); math.Abs(got-3.85) > 1e-12 {
		t.Fatalf("P95 got %v want3.85", got)
	}
	if got := benchmarkPercentile([]float64{4, 1, 3, 2}, .5); got != 2.5 {
		t.Fatalf("median got %v want2.5", got)
	}
	if benchmarkPercentile(nil, .95) != 0 {
		t.Fatal("empty completion sample has latency")
	}
}
