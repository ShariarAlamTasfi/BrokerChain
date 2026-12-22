package main

import (
	"blockEmulator/rfchain"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const genesisBalance = "100000000000000000000000000000000000000000000"

var domains = []string{"TS0", "TS1", "MS0"}
var brokerIDs = []string{"broker-a", "broker-b", "broker-c"}

type privateKeys struct {
	Actors  map[string]string `json:"actors"`
	Members map[string]string `json:"members"`
}
type ownedPrivateKey struct {
	Owner string `json:"owner"`
	Key   string `json:"key"`
}
type setupManifest struct {
	Version        string `json:"version"`
	Network        string `json:"network"`
	Dataset        string `json:"dataset,omitempty"`
	DatasetHash    string `json:"dataset_sha256,omitempty"`
	AcceptedInputs int    `json:"accepted_inputs"`
	GenesisTotal   string `json:"genesis_total"`
	TrustProfile   string `json:"trust_profile"`
}
type headSummary struct {
	Height  uint64 `json:"height"`
	Hash    string `json:"hash"`
	Root    string `json:"state_root"`
	Members int    `json:"members"`
}
type caseResult struct {
	ElapsedSeconds          float64              `json:"elapsed_seconds,omitempty"`
	ID                      string               `json:"id"`
	Mode                    string               `json:"mode"`
	Broker                  string               `json:"broker,omitempty"`
	Value                   string               `json:"value"`
	Terms                   rfchain.PaymentTerms `json:"terms"`
	Terminal                string               `json:"terminal"`
	SourceCertificate       *rfchain.Certificate `json:"source_certificate,omitempty"`
	DestinationCertificate  *rfchain.Certificate `json:"destination_certificate,omitempty"`
	ManagerCertificate      *rfchain.Certificate `json:"manager_certificate,omitempty"`
	CompensationCertificate *rfchain.Certificate `json:"compensation_certificate,omitempty"`
	AckCertificate          *rfchain.Certificate `json:"ack_certificate,omitempty"`
	Passed                  bool                 `json:"passed"`
	Checks                  map[string]bool      `json:"checks"`
}
type fundingResult struct {
	Source                  string              `json:"source"`
	BrokerID                string              `json:"broker_id"`
	Value                   string              `json:"value"`
	FundingCertificate      rfchain.Certificate `json:"funding_certificate"`
	RegistrationCertificate rfchain.Certificate `json:"registration_certificate"`
}
type runReport struct {
	Benchmark       *BenchmarkSummary         `json:"benchmark,omitempty"`
	WorkloadSeconds float64                   `json:"workload_seconds,omitempty"`
	Version         string                    `json:"version"`
	Mode            string                    `json:"mode"`
	Passed          bool                      `json:"passed"`
	TrustProfile    string                    `json:"trust_profile"`
	Limitations     []string                  `json:"limitations"`
	Network         string                    `json:"network"`
	Started         string                    `json:"started"`
	Finished        string                    `json:"finished"`
	Dataset         string                    `json:"dataset,omitempty"`
	DatasetHash     string                    `json:"dataset_sha256,omitempty"`
	Seed            int64                     `json:"seed,omitempty"`
	FaultRate       int                       `json:"fault_rate_percent,omitempty"`
	Inputs          int                       `json:"original_inputs"`
	Completed       int                       `json:"original_completed"`
	Direct          int                       `json:"direct_completed"`
	Cross           int                       `json:"cross_completed"`
	Ordinary        int                       `json:"ordinary_completed"`
	Compensated     int                       `json:"compensated_completed"`
	Unavailable     int                       `json:"unavailable"`
	Cancelled       int                       `json:"cancelled"`
	Rejections      int                       `json:"expected_rejections"`
	Replays         int                       `json:"identical_replays"`
	GenesisTotal    string                    `json:"genesis_total"`
	ConservedTotal  string                    `json:"conserved_total"`
	Checks          map[string]bool           `json:"checks"`
	Heads           map[string]headSummary    `json:"heads"`
	Brokers         map[string]rfchain.Broker `json:"brokers"`
	Funding         []fundingResult           `json:"funding"`
	Cases           []caseResult              `json:"cases"`
	Errors          []string                  `json:"errors"`
}

func readJSON(path string, v interface{}) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
func writeJSON(path string, v interface{}) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
func loadRun(run string) (rfchain.Config, privateKeys, setupManifest, error) {
	var cfg rfchain.Config
	var keys privateKeys
	var manifest setupManifest
	if err := readJSON(filepath.Join(run, "config.json"), &cfg); err != nil {
		return cfg, keys, manifest, err
	}
	if err := readJSON(filepath.Join(run, "keys", "users.json"), &keys); err != nil {
		return cfg, keys, manifest, err
	}
	err := readJSON(filepath.Join(run, "manifest.json"), &manifest)
	return cfg, keys, manifest, err
}
func loadOwnedKey(run, role, owner string) (ed25519.PrivateKey, error) {
	var record ownedPrivateKey
	if err := readJSON(filepath.Join(run, "keys", role, owner+".json"), &record); err != nil {
		return nil, err
	}
	if record.Owner != owner {
		return nil, errors.New("private key owner mismatch")
	}
	key, err := decodeKey(record.Key)
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(ed25519.NewKeyFromSeed(key.Seed())) != record.Key {
		return nil, errors.New("private key seed mismatch")
	}
	return key, nil
}
func freshKey() (string, string, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(pub), hex.EncodeToString(key), nil
}
func decodeKey(v string) (ed25519.PrivateKey, error) {
	key, err := hex.DecodeString(v)
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key")
	}
	return ed25519.PrivateKey(key), nil
}
func initialTotal(cfg rfchain.Config) (string, error) {
	states := map[string]*rfchain.State{}
	for domain := range cfg.Committees {
		states[domain] = rfchain.NewState(cfg, domain)
	}
	v, err := rfchain.TotalConserved(states)
	if err != nil {
		return "", err
	}
	return v.String(), nil
}

func initRun(args []string) error {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	run := flags.String("run", "", "fresh output directory")
	base := flags.Int("base-port", 24200, "first of fifteen localhost ports")
	dataset := flags.String("dataset", "", "optional BlockEmulator CSV")
	count := flags.Int("count", 0, "number of accepted positive CSV inputs to provision")
	batchCapacity := flags.Int("batch-capacity", 0, "maximum real commands per block; zero preserves single-command mode")
	timeoutMillis := flags.Uint64("timeout-ms", 3000, "immutable source waiting duration in milliseconds")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *run == "" || *base < 1024 || *base > 65521 || *count < 0 || *count > 10000 || *batchCapacity < 0 || *batchCapacity > rfchain.MaxBatchTransactions || *timeoutMillis == 0 {
		return errors.New("invalid run, port or count")
	}
	var inputs []workloadInput
	var hash string
	var err error
	if *dataset != "" {
		if *count <= 0 {
			return errors.New("dataset initialization requires positive --count")
		}
		inputs, hash, err = readWorkload(*dataset, *count)
		if err != nil {
			return err
		}
	}
	networkBytes := make([]byte, 16)
	if _, err = rand.Read(networkBytes); err != nil {
		return err
	}
	cfg := rfchain.Config{Network: "rfchain-" + hex.EncodeToString(networkBytes), Manager: "MS0", Committees: map[string]rfchain.Committee{}, AccountKeys: map[string]string{}, Genesis: map[string]map[string]string{"TS0": {}, "TS1": {}, "MS0": {}}, TimeoutTicks: 3000, InitialReputation: 100, MaximumReputation: 100, MinimumReputation: 60, Reward: 1, Penalty: 5, ClockAccount: "clock", Consensus: "pbft-v3", BrokerURLs: map[string]string{}}
	cfg.BatchCapacity = *batchCapacity
	cfg.TimeoutTicks = *timeoutMillis
	keys := privateKeys{Actors: map[string]string{}, Members: map[string]string{}}
	actors := map[string]bool{"alice": true, "bob": true, "carol": true, "clock": true}
	for _, id := range brokerIDs {
		actors[id] = true
		cfg.Genesis["TS0"][id] = genesisBalance
		cfg.Genesis["TS1"][id] = genesisBalance
	}
	cfg.Genesis["TS0"]["alice"] = genesisBalance
	cfg.Genesis["TS1"]["bob"] = genesisBalance
	cfg.Genesis["TS1"]["carol"] = genesisBalance
	for _, in := range inputs {
		actors[in.Sender] = true
		actors[in.Recipient] = true
		cfg.Genesis[in.Source][in.Sender] = genesisBalance
		cfg.Genesis[in.Destination][in.Recipient] = genesisBalance
	}
	ordered := []string{}
	for id := range actors {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	for _, id := range ordered {
		pub, key, e := freshKey()
		if e != nil {
			return e
		}
		cfg.AccountKeys[id] = pub
		keys.Actors[id] = key
	}
	port := *base
	for _, domain := range domains {
		committee := rfchain.Committee{}
		for i := 0; i < 4; i++ {
			id := fmt.Sprintf("%s-%d", domain, i)
			pub, key, e := freshKey()
			if e != nil {
				return e
			}
			keys.Members[id] = key
			committee.Members = append(committee.Members, rfchain.Member{ID: id, PublicKey: pub, URL: fmt.Sprintf("http://127.0.0.1:%d", port)})
			port++
		}
		cfg.Committees[domain] = committee
	}
	for _, broker := range brokerIDs {
		cfg.BrokerURLs[broker] = fmt.Sprintf("http://127.0.0.1:%d", port)
		port++
	}
	total, err := initialTotal(cfg)
	if err != nil {
		return err
	}
	manifest := setupManifest{Version: "rfchain-pbft-v3", Network: cfg.Network, Dataset: *dataset, DatasetHash: hash, AcceptedInputs: len(inputs), GenesisTotal: total, TrustProfile: "12 independent authenticated PBFT replicas in three four-member committees; three separate broker services holding their own keys; quorum-finalized linked blocks and Merkle inclusion proofs"}
	if err = os.MkdirAll(filepath.Dir(*run), 0700); err != nil {
		return err
	}
	if err = os.Mkdir(*run, 0700); err != nil {
		return fmt.Errorf("init requires a fresh directory: %w", err)
	}
	for _, dir := range []string{"data", "console"} {
		if err = os.Mkdir(filepath.Join(*run, dir), 0700); err != nil {
			return err
		}
	}
	for _, dir := range []string{"keys/members", "keys/brokers"} {
		if err = os.MkdirAll(filepath.Join(*run, filepath.FromSlash(dir)), 0700); err != nil {
			return err
		}
	}
	users := privateKeys{Actors: map[string]string{}}
	for id, key := range keys.Actors {
		if cfg.BrokerURLs[id] != "" {
			if err = writeJSON(filepath.Join(*run, "keys", "brokers", id+".json"), ownedPrivateKey{Owner: id, Key: key}); err != nil {
				return err
			}
		} else {
			users.Actors[id] = key
		}
	}
	for id, key := range keys.Members {
		if err = writeJSON(filepath.Join(*run, "keys", "members", id+".json"), ownedPrivateKey{Owner: id, Key: key}); err != nil {
			return err
		}
	}
	if err = writeJSON(filepath.Join(*run, "keys", "users.json"), users); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(*run, "config.json"), cfg); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(*run, "private-keys.json"), keys); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(*run, "manifest.json"), manifest); err != nil {
		return err
	}
	fmt.Printf("Initialized %s: 2 transaction shards, 1 manager shard, 12 PBFT replicas, 3 broker services; genesis total %s\n", *run, total)
	return nil
}

func serveNode(args []string) error {
	flags := flag.NewFlagSet("node", flag.ContinueOnError)
	run := flags.String("run", "", "run directory")
	domain := flags.String("domain", "", "TS0, TS1 or MS0")
	member := flags.String("member", "", "member ID e.g. TS0-0")
	if err := flags.Parse(args); err != nil {
		return err
	}
	var cfg rfchain.Config
	if err := readJSON(filepath.Join(*run, "config.json"), &cfg); err != nil {
		return err
	}
	var url string
	for _, m := range cfg.Committees[*domain].Members {
		if m.ID == *member {
			url = m.URL
		}
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		return errors.New("node endpoint must be a configured localhost HTTP URL")
	}
	key, err := loadOwnedKey(*run, "members", *member)
	if err != nil {
		return err
	}
	replica, err := rfchain.NewReplica(cfg, *domain, *member, key, filepath.Join(*run, "data", *member+".db"))
	if err != nil {
		return err
	}
	defer replica.Close()
	server := &http.Server{Addr: strings.TrimPrefix(url, "http://"), Handler: replica.Handler(), ReadHeaderTimeout: 5 * time.Second}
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
	fmt.Printf("RF-Chain %s %s listening %s restored-height=%d\n", *domain, *member, url, replica.Snapshot().Height)
	err = server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type experiment struct {
	cfg      rfchain.Config
	keys     privateKeys
	manifest setupManifest
	run      string
	client   *rfchain.Client
	report   runReport
	sequence uint64
	trace    *os.File
}

func newExperiment(run, mode string) (*experiment, error) {
	cfg, keys, m, err := loadRun(run)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(run, mode+"-events.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	e := &experiment{cfg: cfg, keys: keys, manifest: m, run: run, client: rfchain.NewClient(cfg), trace: f}
	e.report = runReport{Version: "rfchain-pbft-v3", Mode: mode, Network: cfg.Network, Started: time.Now().UTC().Format(time.RFC3339), TrustProfile: m.TrustProfile, GenesisTotal: m.GenesisTotal, Checks: map[string]bool{}, Heads: map[string]headSummary{}, Brokers: map[string]rfchain.Broker{}, Cases: []caseResult{}, Errors: []string{}, Limitations: []string{"One logical manager shard, as in the RF-Chain baseline.", "Configured static committees and funded genesis accounts; immutable source deadlines in milliseconds, committee clock skew bound 250 ms.", "Independent implementation of the RF-Chain transaction protocol; one executed command per block, no paper-scale batching or bandwidth shaping.", "Static partition for the RF_Broker-style experiment; no Estuary epoch redistribution, CLPA, token-fee economy or unspecified broker rehabilitation.", "No thesis-specific multiple manager shards or custom broker selection."}}
	return e, nil
}
func (e *experiment) command(kind string, p *rfchain.PaymentTerms, actor string, proofs ...rfchain.Certificate) rfchain.Command {
	e.sequence++
	return rfchain.Command{ID: fmt.Sprintf("%s-op-%06d", e.report.Mode, e.sequence), Type: kind, Payment: p, Actor: actor, Proofs: proofs}
}
func (e *experiment) sign(c *rfchain.Command) error {
	if c.Actor == "" {
		return nil
	}
	if e.cfg.BrokerURLs[c.Actor] != "" {
		return nil // Only the independent broker service holds this actor key.
	}
	key, err := decodeKey(e.keys.Actors[c.Actor])
	if err != nil {
		return fmt.Errorf("actor %s: %w", c.Actor, err)
	}
	rfchain.SignCommand(c, key)
	return nil
}
func (e *experiment) commit(ctx context.Context, domain string, c rfchain.Command) (rfchain.Command, rfchain.Certificate, error) {
	if c.Signature == "" {
		if err := e.sign(&c); err != nil {
			return c, rfchain.Certificate{}, err
		}
	}
	c, cert, err := e.submit(ctx, domain, c)
	if err != nil {
		return c, cert, fmt.Errorf("%s %s: %w", domain, c.Type, err)
	}
	if err = json.NewEncoder(e.trace).Encode(struct {
		Domain      string              `json:"domain"`
		Command     rfchain.Command     `json:"command"`
		Certificate rfchain.Certificate `json:"certificate"`
	}{domain, c, cert}); err != nil {
		return c, cert, err
	}
	if err = e.trace.Sync(); err != nil {
		return c, cert, err
	}
	return c, cert, nil
}
func (e *experiment) snapshots(ctx context.Context) (map[string]*rfchain.State, error) {
	states := map[string]*rfchain.State{}
	for _, domain := range domains {
		snapshots, err := e.client.Snapshots(ctx, domain)
		if err != nil {
			return nil, err
		}
		if len(snapshots) != 4 {
			return nil, fmt.Errorf("%s has %d replicas", domain, len(snapshots))
		}
		head := snapshots[0]
		for _, s := range snapshots {
			if s.Height != head.Height || s.Hash != head.Hash || s.State.Root() != head.State.Root() || s.Prepared != nil {
				return nil, fmt.Errorf("%s replica disagreement or pending vote", domain)
			}
		}
		states[domain] = head.State
		e.report.Heads[domain] = headSummary{Height: head.Height, Hash: head.Hash, Root: head.State.Root(), Members: 4}
	}
	total, err := rfchain.TotalConserved(states)
	if err != nil {
		return nil, err
	}
	e.report.ConservedTotal = total.String()
	if total.String() != e.manifest.GenesisTotal {
		return nil, fmt.Errorf("conservation violated: got %s want %s", total.String(), e.manifest.GenesisTotal)
	}
	e.report.Checks["twelve_replica_agreement"] = true
	e.report.Checks["value_conservation"] = true
	e.report.Brokers = states[e.cfg.Manager].Brokers
	return states, nil
}
func (e *experiment) reject(ctx context.Context, domain string, c rfchain.Command) error {
	before, err := e.snapshots(ctx)
	if err != nil {
		return err
	}
	root := before[domain].Root()
	if err = e.sign(&c); err != nil {
		return err
	}
	c, _, err = e.submit(ctx, domain, c)
	if err == nil {
		return fmt.Errorf("unexpected acceptance: %s", c.Type)
	}
	after, checkErr := e.snapshots(ctx)
	if checkErr != nil {
		return checkErr
	}
	if after[domain].Root() != root {
		return errors.New("rejected command changed state")
	}
	e.report.Rejections++
	return json.NewEncoder(e.trace).Encode(map[string]interface{}{"domain": domain, "rejected_command": c, "error": err.Error(), "state_unchanged": true})
}
func (e *experiment) replay(ctx context.Context, domain string, c rfchain.Command) error {
	before, err := e.snapshots(ctx)
	if err != nil {
		return err
	}
	root := before[domain].Root()
	if _, _, err = e.commit(ctx, domain, c); err != nil {
		return err
	}
	after, err := e.snapshots(ctx)
	if err != nil {
		return err
	}
	if after[domain].Root() != root {
		return errors.New("identical replay repeated mutation")
	}
	e.report.Replays++
	return nil
}
func (e *experiment) register(ctx context.Context) error {
	states, err := e.snapshots(ctx)
	if err != nil {
		return err
	}
	if len(states[e.cfg.Manager].Brokers) > 0 {
		return errors.New("experiment requires fresh unregistered state")
	}
	for _, id := range brokerIDs {
		fund := e.command(rfchain.OpFund, nil, id)
		fund.BrokerID = id
		fund.Liquid = genesisBalance
		_, funded, err := e.commit(ctx, "TS0", fund)
		if err != nil {
			return err
		}
		if _, err = e.snapshots(ctx); err != nil {
			return err
		}
		registration := e.command(rfchain.OpRegister, nil, id, funded)
		registration.BrokerID = id
		_, registered, err := e.commit(ctx, e.cfg.Manager, registration)
		if err != nil {
			return err
		}
		e.report.Funding = append(e.report.Funding, fundingResult{Source: "TS0", BrokerID: id, Value: funded.Entry.Event.Value, FundingCertificate: funded, RegistrationCertificate: registered})
		if _, err = e.snapshots(ctx); err != nil {
			return err
		}
	}
	return nil
}
func (e *experiment) finish(err error) error {
	e.report.Completed = e.report.Direct + e.report.Cross
	e.report.Finished = time.Now().UTC().Format(time.RFC3339)
	e.report.Passed = err == nil
	if err != nil {
		e.report.Errors = append(e.report.Errors, err.Error())
	}
	if e.trace != nil {
		_ = e.trace.Close()
	}
	if writeErr := writeJSON(filepath.Join(e.run, e.report.Mode+"-report.json"), e.report); writeErr != nil {
		return writeErr
	}
	if writeErr := writeJSON(filepath.Join(e.run, "report.json"), e.report); writeErr != nil {
		return writeErr
	}
	fmt.Printf("%s passed=%t inputs=%d ordinary=%d compensated=%d unavailable=%d rejections=%d replays=%d\n", e.report.Mode, e.report.Passed, e.report.Inputs, e.report.Ordinary, e.report.Compensated, e.report.Unavailable, e.report.Rejections, e.report.Replays)
	return err
}
func delta(value, change string, add bool) string {
	a, _ := new(big.Int).SetString(value, 10)
	b, _ := new(big.Int).SetString(change, 10)
	if add {
		return a.Add(a, b).String()
	}
	return a.Sub(a, b).String()
}

func inspect(args []string) error {
	flags := flag.NewFlagSet("inspect", flag.ContinueOnError)
	run := flags.String("run", "", "run directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	cfg, keys, m, err := loadRun(*run)
	if err != nil {
		return err
	}
	var original runReport
	if err = readJSON(filepath.Join(*run, "report.json"), &original); err != nil {
		return err
	}
	e := &experiment{run: *run, cfg: cfg, keys: keys, manifest: m, client: rfchain.NewClient(cfg), report: runReport{Mode: "inspect", Version: "rfchain-pbft-v3", Network: cfg.Network, TrustProfile: m.TrustProfile, GenesisTotal: m.GenesisTotal, Heads: map[string]headSummary{}, Checks: map[string]bool{}, Errors: []string{}}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = e.snapshots(ctx)
	if err == nil {
		if !original.Passed || original.Network != cfg.Network {
			err = errors.New("original experiment report not passed or network mismatch")
		}
		for _, domain := range domains {
			if e.report.Heads[domain] != original.Heads[domain] {
				err = fmt.Errorf("%s restart changed head/state", domain)
			}
		}
	}
	e.report.Passed = err == nil
	e.report.Checks["restart_preserved_all_heads"] = err == nil
	e.report.Finished = time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		e.report.Errors = append(e.report.Errors, err.Error())
	}
	if writeErr := writeJSON(filepath.Join(*run, "inspect-report.json"), e.report); writeErr != nil {
		return writeErr
	}
	fmt.Printf("Restart inspection passed=%t; all 12 replicas checked\n", e.report.Passed)
	return err
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rfchain {init|node|broker|demo|replay|benchmark|inspect|pbft-probe} --run DIRECTORY [options]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initRun(os.Args[2:])
	case "node":
		err = serveNode(os.Args[2:])
	case "broker":
		err = serveBroker(os.Args[2:])
	case "demo":
		err = demo(os.Args[2:])
	case "replay":
		err = replayWorkload(os.Args[2:])
	case "benchmark":
		err = benchmarkWorkload(os.Args[2:])
	case "inspect":
		err = inspect(os.Args[2:])
	case "pbft-probe":
		err = runPBFTProbe(os.Args[2:])
	default:
		err = errors.New("unknown command")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
