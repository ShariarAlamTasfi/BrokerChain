package main

import (
	"blockEmulator/rfchain"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type brokerActionRequest struct {
	Domain  string          `json:"domain"`
	Command rfchain.Command `json:"command"`
}

type brokerActionResponse struct {
	Command     rfchain.Command     `json:"command"`
	Certificate rfchain.Certificate `json:"certificate"`
	Error       string              `json:"error,omitempty"`
}

// Each service knows only its own signing key. It validates user admission
// and source finality before signing a broker leg, and submits that leg to the
// destination shard's actual PBFT transport rather than returning a bare vote.
type brokerService struct {
	cfg    rfchain.Config
	id     string
	key    ed25519.PrivateKey
	client *rfchain.Client
}

func newBrokerService(cfg rfchain.Config, id string, key ed25519.PrivateKey) (*brokerService, error) {
	if id == "" || cfg.BrokerURLs[id] == "" || cfg.Consensus != "pbft-v3" || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid broker identity, endpoint or consensus")
	}
	if !bytes.Equal(ed25519.NewKeyFromSeed(key.Seed()), key) || hex.EncodeToString(key.Public().(ed25519.PublicKey)) != cfg.AccountKeys[id] {
		return nil, errors.New("broker private key does not match registered actor")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var independent rfchain.Config
	if err = json.Unmarshal(encoded, &independent); err != nil {
		return nil, err
	}
	return &brokerService{cfg: independent, id: id, key: append(ed25519.PrivateKey(nil), key...), client: rfchain.NewClient(independent)}, nil
}

func exactPaymentProof(cfg rfchain.Config, command rfchain.Command, payment rfchain.PaymentTerms, domain, kind string) error {
	found := 0
	for _, proof := range command.Proofs {
		if err := rfchain.VerifyCertificate(cfg, proof); err != nil {
			return err
		}
		event := proof.Entry.Event
		if proof.Entry.Domain == domain && event.Type == kind && event.ID == payment.ID {
			if event.Payment == nil || *event.Payment != payment {
				return errors.New("broker proof payment binding mismatch")
			}
			found++
		}
	}
	if found != 1 {
		return fmt.Errorf("broker requires exactly one %s proof from %s", kind, domain)
	}
	return nil
}

func (broker *brokerService) authorize(request brokerActionRequest) (rfchain.Command, error) {
	c := request.Command
	if c.ID == "" {
		return c, errors.New("broker action requires command ID")
	}
	if _, ok := broker.cfg.Committees[request.Domain]; !ok {
		return c, errors.New("broker action targets unknown shard")
	}
	switch c.Type {
	case rfchain.OpFund:
		liquid, valid := new(big.Int).SetString(c.Liquid, 10)
		_, accountExists := broker.cfg.Genesis[request.Domain][broker.id]
		if request.Domain == broker.cfg.Manager || !accountExists || c.Actor != broker.id || c.BrokerID != broker.id || c.Payment != nil || !valid || liquid.Sign() <= 0 || liquid.String() != c.Liquid {
			return c, errors.New("broker funding identity or route mismatch")
		}
		rfchain.SignCommand(&c, broker.key)
	case rfchain.OpRegister:
		if request.Domain != broker.cfg.Manager || c.Actor != broker.id || c.BrokerID != broker.id || c.Payment != nil {
			return c, errors.New("broker registration identity or route mismatch")
		}
		found := 0
		for _, proof := range c.Proofs {
			if err := rfchain.VerifyCertificate(broker.cfg, proof); err != nil {
				return c, err
			}
			if proof.Entry.Domain != broker.cfg.Manager && proof.Entry.Event.Type == "funded" && proof.Entry.Event.BrokerID == broker.id {
				found++
			}
		}
		if found != 1 {
			return c, errors.New("broker registration requires its finalized funding proof")
		}
		rfchain.SignCommand(&c, broker.key)
	case rfchain.OpSourcePay:
		if c.Payment == nil || c.Payment.Broker != broker.id || c.Actor != c.Payment.Sender || request.Domain != c.Payment.Source {
			return c, errors.New("broker source authorization identity or route mismatch")
		}
		if err := rfchain.VerifyActor(broker.cfg, c, c.Payment.Sender); err != nil {
			return c, err
		}
		if err := exactPaymentProof(broker.cfg, c, *c.Payment, broker.cfg.Manager, "reserved"); err != nil {
			return c, err
		}
		rfchain.SignBrokerCommand(&c, broker.key)
	case rfchain.OpAttempt:
		if c.Payment == nil || c.Payment.Broker != broker.id || c.Actor != broker.id || request.Domain != c.Payment.Destination || c.Attempt == nil {
			return c, errors.New("broker destination attempt identity or route mismatch")
		}
		if err := exactPaymentProof(broker.cfg, c, *c.Payment, c.Payment.Source, "source_paid"); err != nil {
			return c, err
		}
		// Deliberately malformed attempts are signed by this actual key owner
		// during the malicious-broker experiment, then checked by the shard.
		rfchain.SignCommand(&c, broker.key)
	default:
		return c, errors.New("broker cannot authorize this operation")
	}
	return c, nil
}

func (broker *brokerService) Handler() http.Handler {
	mux := http.NewServeMux()
	broker.registerBatchAuthorization(mux)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"broker": broker.id, "network": broker.cfg.Network})
	})
	mux.HandleFunc("/act", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(brokerActionResponse{Error: "POST required"})
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))
		decoder.DisallowUnknownFields()
		var request brokerActionRequest
		if err := decoder.Decode(&request); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(brokerActionResponse{Error: err.Error()})
			return
		}
		var trailing interface{}
		if err := decoder.Decode(&trailing); err != io.EOF {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(brokerActionResponse{Error: "trailing broker request JSON"})
			return
		}
		command, err := broker.authorize(request)
		response := brokerActionResponse{Command: command}
		if err == nil {
			response.Certificate, err = broker.client.Commit(r.Context(), request.Domain, command)
		}
		if err != nil {
			response.Error = err.Error()
			w.WriteHeader(http.StatusBadRequest)
		}
		_ = json.NewEncoder(w).Encode(response)
	})
	return mux
}

func serveBroker(args []string) error {
	flags := flag.NewFlagSet("broker", flag.ContinueOnError)
	run := flags.String("run", "", "run directory")
	id := flags.String("broker", "", "broker actor ID")
	if err := flags.Parse(args); err != nil {
		return err
	}
	var cfg rfchain.Config
	if err := readJSON(filepath.Join(*run, "config.json"), &cfg); err != nil {
		return err
	}
	url := cfg.BrokerURLs[*id]
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		return errors.New("broker endpoint must be a configured localhost HTTP URL")
	}
	key, err := loadOwnedKey(*run, "brokers", *id)
	if err != nil {
		return err
	}
	broker, err := newBrokerService(cfg, *id, key)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: strings.TrimPrefix(url, "http://"), Handler: broker.Handler(), ReadHeaderTimeout: 5 * time.Second}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-signals:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(ctx)
		case <-done:
		}
	}()
	fmt.Printf("RF-Chain broker %s listening %s; holds only its own key\n", *id, url)
	err = server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func brokerFor(cfg rfchain.Config, command rfchain.Command) string {
	switch command.Type {
	case rfchain.OpFund, rfchain.OpRegister:
		if cfg.BrokerURLs[command.Actor] != "" {
			return command.Actor
		}
	case rfchain.OpSourcePay, rfchain.OpAttempt:
		if command.Payment != nil && cfg.BrokerURLs[command.Payment.Broker] != "" {
			return command.Payment.Broker
		}
	}
	return ""
}

func (e *experiment) submit(ctx context.Context, domain string, command rfchain.Command) (rfchain.Command, rfchain.Certificate, error) {
	broker := brokerFor(e.cfg, command)
	if broker == "" {
		certificate, err := e.client.Commit(ctx, domain, command)
		return command, certificate, err
	}
	payload, err := json.Marshal(brokerActionRequest{Domain: domain, Command: command})
	if err != nil {
		return command, rfchain.Certificate{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.BrokerURLs[broker]+"/act", bytes.NewReader(payload))
	if err != nil {
		return command, rfchain.Certificate{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := e.client.HTTPClient.Do(request)
	if err != nil {
		return command, rfchain.Certificate{}, err
	}
	defer response.Body.Close()
	var result brokerActionResponse
	if err = json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(&result); err != nil {
		return command, rfchain.Certificate{}, err
	}
	if response.StatusCode != http.StatusOK || result.Error != "" {
		if result.Command.ID != "" {
			command = result.Command
		}
		return command, result.Certificate, fmt.Errorf("broker %s: %s", broker, result.Error)
	}
	expected, returned := command, result.Command
	expected.Signature, returned.Signature = "", ""
	expected.BrokerSignature, returned.BrokerSignature = "", ""
	if rfchain.CommandHash(expected) != rfchain.CommandHash(returned) {
		return result.Command, result.Certificate, errors.New("broker changed submitted command")
	}
	if err = rfchain.VerifyCertificate(e.cfg, result.Certificate); err != nil {
		return result.Command, result.Certificate, err
	}
	if result.Certificate.Entry.Domain != domain || result.Certificate.Entry.CommandHash != rfchain.CommandHash(result.Command) {
		return result.Command, result.Certificate, errors.New("broker returned unrelated execution receipt")
	}
	return result.Command, result.Certificate, nil
}
