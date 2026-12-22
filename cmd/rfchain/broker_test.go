package main

import (
	"blockEmulator/rfchain"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func brokerTestIdentity(t *testing.T) (string, rfchain.Config, ed25519.PrivateKey) {
	t.Helper()
	run := filepath.Join(t.TempDir(), "broker-authorization")
	if err := initRun([]string{"--run", run}); err != nil {
		t.Fatal(err)
	}
	cfg, _, _, err := loadRun(run)
	if err != nil {
		t.Fatal(err)
	}
	key, err := loadOwnedKey(run, "brokers", "broker-a")
	if err != nil {
		t.Fatal(err)
	}
	return run, cfg, key
}

func copyBrokerRequest(t *testing.T, request brokerActionRequest) brokerActionRequest {
	t.Helper()
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var copy brokerActionRequest
	if err = json.Unmarshal(data, &copy); err != nil {
		t.Fatal(err)
	}
	return copy
}

func TestBrokerOwnedIdentityAndKeyIsolation(t *testing.T) {
	run, cfg, key := brokerTestIdentity(t)
	broker, err := newBrokerService(cfg, "broker-a", key)
	if err != nil {
		t.Fatal(err)
	}
	memberKey, err := loadOwnedKey(run, "members", "TS0-0")
	if err != nil {
		t.Fatal(err)
	}
	corruptKey := append(ed25519.PrivateKey(nil), key...)
	corruptKey[len(corruptKey)-1] ^= 1
	for _, test := range []struct {
		name string
		id   string
		key  ed25519.PrivateKey
	}{
		{"another broker identity", "broker-b", key},
		{"validator key used as broker", "broker-a", memberKey},
		{"unknown identity", "unregistered-broker", key},
		{"empty identity", "", key},
		{"truncated key", "broker-a", key[:32]},
		{"inconsistent seed and public half", "broker-a", corruptKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := newBrokerService(cfg, test.id, test.key); err == nil {
				t.Fatal("broker accepted another identity or unusable private key")
			}
		})
	}
	_, users, _, err := loadRun(run)
	if err != nil {
		t.Fatal(err)
	}
	if len(users.Members) != 0 {
		t.Fatal("driver key bundle contains validator keys")
	}
	for _, id := range brokerIDs {
		if users.Actors[id] != "" {
			t.Fatalf("driver key bundle contains broker key %s", id)
		}
	}
	// Relabeling an owned file cannot turn broker-a's key into broker-b's key.
	if err := writeJSON(filepath.Join(run, "keys", "brokers", "broker-b.json"), ownedPrivateKey{Owner: "broker-a", Key: hex.EncodeToString(key)}); err != nil {
		t.Fatal(err)
	}
	if _, err = loadOwnedKey(run, "brokers", "broker-b"); err == nil {
		t.Fatal("owned-key loader accepted a relabeled broker key")
	}
	// The service owns a copy of configuration and key material: a caller's
	// subsequent mutation must not change the identity under which it signs.
	var original rfchain.Config
	if err = readJSON(filepath.Join(run, "config.json"), &original); err != nil {
		t.Fatal(err)
	}
	cfg.AccountKeys["broker-a"] = cfg.AccountKeys["broker-b"]
	cfg.BrokerURLs["broker-a"] = ""
	delete(cfg.Genesis["TS0"], "broker-a")
	key[0] ^= 1
	request := brokerActionRequest{Domain: "TS0", Command: rfchain.Command{Type: rfchain.OpFund, ID: "owned-funding", Actor: "broker-a", BrokerID: "broker-a", Liquid: "10"}}
	command, err := broker.authorize(request)
	if err != nil {
		t.Fatal(err)
	}
	if err = rfchain.VerifyActor(original, command, "broker-a"); err != nil {
		t.Fatalf("external mutation altered service signing identity: %v", err)
	}
	if err = rfchain.VerifyActor(original, command, "broker-b"); err == nil {
		t.Fatal("broker-a signature was accepted as broker-b")
	}
}

func TestBrokerRequiresUserAuthorizationAndBoundFinality(t *testing.T) {
	run, _, _ := brokerTestIdentity(t)
	startTestNetwork(t, run)
	e, err := newExperiment(run, "broker-auth-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.trace.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err = e.register(ctx); err != nil {
		t.Fatal(err)
	}
	key, err := loadOwnedKey(run, "brokers", "broker-a")
	if err != nil {
		t.Fatal(err)
	}
	broker, err := newBrokerService(e.cfg, "broker-a", key)
	if err != nil {
		t.Fatal(err)
	}
	payment := rfchain.PaymentTerms{ID: "broker-auth-parent", Source: "TS0", Destination: "TS1", Sender: "alice", Recipient: "bob", Broker: "broker-a", Value: "17"}
	_, reserved, err := e.commit(ctx, e.cfg.Manager, e.command(rfchain.OpReserve, &payment, payment.Sender))
	if err != nil {
		t.Fatal(err)
	}
	source := brokerActionRequest{Domain: payment.Source, Command: e.command(rfchain.OpSourcePay, &payment, payment.Sender, reserved)}
	if err = e.sign(&source.Command); err != nil {
		t.Fatal(err)
	}
	validSource, err := broker.authorize(source)
	if err != nil {
		t.Fatal(err)
	}
	if validSource.Signature != source.Command.Signature || rfchain.VerifyActor(e.cfg, validSource, payment.Sender) != nil || rfchain.VerifyBrokerActor(e.cfg, validSource, "broker-a") != nil {
		t.Fatal("source authorization did not preserve user intent and add the selected broker's separate signature")
	}
	for _, test := range []struct {
		name   string
		change func(*brokerActionRequest)
	}{
		{"missing user signature", func(r *brokerActionRequest) { r.Command.Signature = "" }},
		{"forged user signature", func(r *brokerActionRequest) { rfchain.SignCommand(&r.Command, key) }},
		{"wrong source route", func(r *brokerActionRequest) { r.Domain = payment.Destination }},
		{"another selected broker", func(r *brokerActionRequest) { r.Command.Payment.Broker = "broker-b" }},
		{"different actor", func(r *brokerActionRequest) { r.Command.Actor = "carol" }},
		{"missing reservation", func(r *brokerActionRequest) { r.Command.Proofs = nil; _ = e.sign(&r.Command) }},
		{"duplicate reservation", func(r *brokerActionRequest) {
			r.Command.Proofs = append(r.Command.Proofs, reserved)
			_ = e.sign(&r.Command)
		}},
		{"funding proof substituted for reservation", func(r *brokerActionRequest) {
			r.Command.Proofs = []rfchain.Certificate{e.report.Funding[0].FundingCertificate}
			_ = e.sign(&r.Command)
		}},
		{"unrelated payment with valid user signature", func(r *brokerActionRequest) { r.Command.Payment.Value = "18"; _ = e.sign(&r.Command) }},
		{"under-quorum reservation", func(r *brokerActionRequest) {
			r.Command.Proofs[0].Signatures = r.Command.Proofs[0].Signatures[:2]
			_ = e.sign(&r.Command)
		}},
		{"forged included reservation", func(r *brokerActionRequest) {
			r.Command.Proofs[0].Block.Transaction.Command.ID = "different-execution"
			_ = e.sign(&r.Command)
		}},
	} {
		t.Run("source/"+test.name, func(t *testing.T) {
			request := copyBrokerRequest(t, source)
			test.change(&request)
			if command, err := broker.authorize(request); err == nil || command.BrokerSignature != "" {
				t.Fatal("broker signed an unauthorized first leg")
			}
		})
	}
	// Obtain the source receipt from actual peer consensus, then test the broker
	// boundary with finality evidence rather than a hand-built signed fixture.
	_, sourceCertificate, err := e.commit(ctx, payment.Source, validSource)
	if err != nil {
		t.Fatal(err)
	}
	attempt := brokerActionRequest{Domain: payment.Destination, Command: e.command(rfchain.OpAttempt, &payment, "broker-a", sourceCertificate)}
	attempt.Command.Attempt = &rfchain.Attempt{Recipient: payment.Recipient, Value: payment.Value}
	validAttempt, err := broker.authorize(attempt)
	if err != nil || rfchain.VerifyActor(e.cfg, validAttempt, "broker-a") != nil {
		t.Fatalf("finalized selected-broker attempt rejected: %v", err)
	}
	// An actual malicious broker can sign bad output. That output must reach
	// the destination's RF-Chain validation/compensation path for testing.
	malformed := copyBrokerRequest(t, attempt)
	malformed.Command.Attempt.Value = "16"
	if signed, err := broker.authorize(malformed); err != nil || rfchain.VerifyActor(e.cfg, signed, "broker-a") != nil {
		t.Fatalf("service prevented the explicitly supported malformed-broker experiment: %v", err)
	}
	before, err := e.snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*brokerActionRequest)
	}{
		{"missing source receipt", func(r *brokerActionRequest) { r.Command.Proofs = nil }},
		{"reservation substituted for source receipt", func(r *brokerActionRequest) { r.Command.Proofs = []rfchain.Certificate{reserved} }},
		{"duplicate source receipt", func(r *brokerActionRequest) { r.Command.Proofs = append(r.Command.Proofs, sourceCertificate) }},
		{"under-quorum source", func(r *brokerActionRequest) { r.Command.Proofs[0].Signatures = r.Command.Proofs[0].Signatures[:2] }},
		{"altered finalized source route", func(r *brokerActionRequest) { r.Command.Proofs[0].Entry.Domain = payment.Destination }},
		{"different intended recipient", func(r *brokerActionRequest) { r.Command.Payment.Recipient = "carol" }},
		{"wrong destination route", func(r *brokerActionRequest) { r.Domain = payment.Source }},
		{"another broker", func(r *brokerActionRequest) { r.Command.Payment.Broker = "broker-b" }},
		{"another actor", func(r *brokerActionRequest) { r.Command.Actor = "broker-b" }},
		{"missing attempt body", func(r *brokerActionRequest) { r.Command.Attempt = nil }},
	} {
		t.Run("destination/"+test.name, func(t *testing.T) {
			request := copyBrokerRequest(t, attempt)
			test.change(&request)
			if command, err := broker.authorize(request); err == nil || command.Signature != "" {
				t.Fatal("broker signed a destination leg without matching final source authorization")
			}
		})
	}
	registration := brokerActionRequest{Domain: e.cfg.Manager, Command: rfchain.Command{ID: "registration-proof-check", Type: rfchain.OpRegister, Actor: "broker-a", BrokerID: "broker-a", Proofs: []rfchain.Certificate{e.report.Funding[0].FundingCertificate}}}
	if command, err := broker.authorize(registration); err != nil || rfchain.VerifyActor(e.cfg, command, "broker-a") != nil {
		t.Fatalf("own finalized funding proof was rejected: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(*brokerActionRequest)
	}{
		{"no funding", func(r *brokerActionRequest) { r.Command.Proofs = nil }},
		{"another broker's funding", func(r *brokerActionRequest) {
			r.Command.Proofs = []rfchain.Certificate{e.report.Funding[1].FundingCertificate}
		}},
		{"duplicate funding", func(r *brokerActionRequest) { r.Command.Proofs = append(r.Command.Proofs, r.Command.Proofs[0]) }},
		{"transaction shard registration", func(r *brokerActionRequest) { r.Domain = payment.Source }},
	} {
		t.Run("registration/"+test.name, func(t *testing.T) {
			request := copyBrokerRequest(t, registration)
			test.change(&request)
			if command, err := broker.authorize(request); err == nil || command.Signature != "" {
				t.Fatal("broker signed registration without its unique finalized deposit")
			}
		})
	}
	after, err := e.snapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for domain, state := range before {
		if state.Root() != after[domain].Root() {
			t.Fatalf("authorization alone mutated %s ledger", domain)
		}
	}
}

func TestBrokerHTTPRejectsUnauthorizedAndMalformedRequests(t *testing.T) {
	_, cfg, key := brokerTestIdentity(t)
	broker, err := newBrokerService(cfg, "broker-a", key)
	if err != nil {
		t.Fatal(err)
	}
	requestCalls := 0
	// All these requests must fail before any shard RPC. Replace the client
	// transport with a counter rather than allowing an accidental real submit.
	broker.client.HTTPClient.Transport = brokerRejectTransport{calls: &requestCalls}
	for _, test := range []struct {
		name, method, body string
		status             int
	}{
		{"get action", http.MethodGet, "", http.StatusMethodNotAllowed},
		{"truncated JSON", http.MethodPost, `{"domain":`, http.StatusBadRequest},
		{"unknown request field", http.MethodPost, `{"domain":"TS0","extra":true,"command":{"type":"fund","id":"x"}}`, http.StatusBadRequest},
		{"unknown command field", http.MethodPost, `{"domain":"TS0","command":{"type":"fund","id":"x","extra":true}}`, http.StatusBadRequest},
		{"trailing JSON", http.MethodPost, `{"domain":"TS0","command":{"type":"fund","id":"x"}} {}`, http.StatusBadRequest},
		{"empty command ID", http.MethodPost, `{"domain":"TS0","command":{"type":"fund","actor":"broker-a","broker_id":"broker-a","liquid":"10"}}`, http.StatusBadRequest},
		{"unknown shard", http.MethodPost, `{"domain":"other","command":{"type":"fund","id":"x"}}`, http.StatusBadRequest},
		{"service asked to compensate", http.MethodPost, `{"domain":"MS0","command":{"type":"compensate","id":"x"}}`, http.StatusBadRequest},
		{"service asked to sign another broker", http.MethodPost, `{"domain":"TS0","command":{"type":"fund","id":"x","actor":"broker-b","broker_id":"broker-b","liquid":"10"}}`, http.StatusBadRequest},
		{"manager funding", http.MethodPost, `{"domain":"MS0","command":{"type":"fund","id":"x","actor":"broker-a","broker_id":"broker-a","liquid":"10"}}`, http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			writer := httptest.NewRecorder()
			broker.Handler().ServeHTTP(writer, httptest.NewRequest(test.method, "/act", strings.NewReader(test.body)))
			if writer.Code != test.status {
				t.Fatalf("got HTTP %d, want %d", writer.Code, test.status)
			}
			var result brokerActionResponse
			if err := json.Unmarshal(writer.Body.Bytes(), &result); err != nil || result.Error == "" || len(result.Certificate.Signatures) != 0 {
				t.Fatalf("rejected action returned no error or an execution receipt: %s", writer.Body.String())
			}
		})
	}
	if requestCalls != 0 {
		t.Fatalf("invalid requests attempted %d shard RPCs", requestCalls)
	}
}

type brokerRejectTransport struct{ calls *int }

func (transport brokerRejectTransport) RoundTrip(*http.Request) (*http.Response, error) {
	*transport.calls = *transport.calls + 1
	return nil, context.Canceled
}
