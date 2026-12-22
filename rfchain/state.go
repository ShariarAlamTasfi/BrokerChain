package rfchain

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
)

// State is one shard's durable, deterministic ledger. Amounts are canonical
// decimal integers: no token value passes through floating point or int64.
type State struct {
	Domain          string                   `json:"domain"`
	Clock           uint64                   `json:"clock"`
	Accounts        map[string]string        `json:"accounts"`
	Nonces          map[string]uint64        `json:"nonces"`
	NonceClaims     map[string]string        `json:"nonce_claims"`
	Brokers         map[string]Broker        `json:"brokers"`
	Payments        map[string]PaymentRecord `json:"payments"`
	Funding         map[string]FundingRecord `json:"funding"`
	ImportedFunding map[string]bool          `json:"imported_funding"`
	Outbox          map[string]Obligation    `json:"outbox"`
	Applied         map[string]Event         `json:"applied"`
	CommandHashes   map[string]string        `json:"command_hashes"`
}
type Broker struct {
	ID         string `json:"id"`
	Deposit    string `json:"deposit"`
	Held       string `json:"held"`
	Liquid     string `json:"liquid"`
	Reputation int64  `json:"reputation"`
	Gamma      int64  `json:"gamma_millionths"`
}
type PaymentRecord struct {
	Terms        PaymentTerms `json:"terms"`
	Status       string       `json:"status"`
	Deadline     uint64       `json:"deadline,omitempty"`
	Reason       string       `json:"reason,omitempty"`
	TimeoutTicks uint64       `json:"timeout_ticks,omitempty"`
	ArmedAt      uint64       `json:"armed_at,omitempty"`
}
type FundingRecord struct {
	ID       string `json:"id"`
	BrokerID string `json:"broker_id"`
	Value    string `json:"value"`
	Liquid   string `json:"liquid"`
	Gamma    int64  `json:"gamma_millionths"`
}
type Obligation struct {
	Payment PaymentTerms `json:"payment"`
	Value   string       `json:"value"`
	Acked   bool         `json:"acked"`
}

func NewState(cfg Config, domain string) *State {
	s := &State{Domain: domain, Accounts: map[string]string{}, Nonces: map[string]uint64{}, NonceClaims: map[string]string{}, Brokers: map[string]Broker{}, Payments: map[string]PaymentRecord{}, Funding: map[string]FundingRecord{}, ImportedFunding: map[string]bool{}, Outbox: map[string]Obligation{}, Applied: map[string]Event{}, CommandHashes: map[string]string{}}
	for account, balance := range cfg.Genesis[domain] {
		s.Accounts[account] = balance
	}
	return s
}
func (s *State) clone() (*State, error) {
	b, e := json.Marshal(s)
	if e != nil {
		return nil, e
	}
	var n State
	if e = json.Unmarshal(b, &n); e != nil {
		return nil, e
	}
	return &n, nil
}
func amount(v string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(v, 10)
	if !ok || n.Sign() < 0 || n.String() != v {
		return nil, fmt.Errorf("noncanonical nonnegative amount %q", v)
	}
	return n, nil
}
func positive(v string) (*big.Int, error) {
	n, e := amount(v)
	if e != nil {
		return nil, e
	}
	if n.Sign() == 0 {
		return nil, errors.New("amount must be positive")
	}
	return n, nil
}
func balance(s *State, account string) (*big.Int, error) {
	v, ok := s.Accounts[account]
	if !ok {
		return new(big.Int), nil
	}
	return amount(v)
}
func transfer(s *State, from, to, value string) error {
	v, e := positive(value)
	if e != nil {
		return e
	}
	a, e := balance(s, from)
	if e != nil {
		return e
	}
	if a.Cmp(v) < 0 {
		return errors.New("insufficient account funds")
	}
	if from == to {
		return nil
	}
	b, e := balance(s, to)
	if e != nil {
		return e
	}
	s.Accounts[from] = new(big.Int).Sub(a, v).String()
	s.Accounts[to] = new(big.Int).Add(b, v).String()
	return nil
}
func debit(s *State, from, value string) error {
	v, e := positive(value)
	if e != nil {
		return e
	}
	a, e := balance(s, from)
	if e != nil {
		return e
	}
	if a.Cmp(v) < 0 {
		return errors.New("insufficient account funds")
	}
	s.Accounts[from] = new(big.Int).Sub(a, v).String()
	return nil
}
func credit(s *State, to, value string) error {
	v, e := positive(value)
	if e != nil {
		return e
	}
	a, e := balance(s, to)
	if e != nil {
		return e
	}
	s.Accounts[to] = new(big.Int).Add(a, v).String()
	return nil
}

// DepositFor implements eta=min(0.4+0.1*(r/Rmax+gamma),0.5).
// Fractional base units round down, matching the paper's token-unit model.
func DepositFor(liquid string, reputation, max int64, gamma int64) (string, error) {
	v, e := positive(liquid)
	if e != nil {
		return "", e
	}
	if max <= 0 || reputation < 0 || gamma < 0 || gamma > 1000000 {
		return "", errors.New("invalid collateral parameters")
	}
	den := new(big.Int).Mul(big.NewInt(max), big.NewInt(1000000))
	num := new(big.Int).Mul(big.NewInt(400000), den)
	num.Add(num, new(big.Int).Mul(big.NewInt(100000), new(big.Int).Mul(big.NewInt(reputation), big.NewInt(1000000))))
	num.Add(num, new(big.Int).Mul(big.NewInt(100000), new(big.Int).Mul(big.NewInt(gamma), big.NewInt(max))))
	cap := new(big.Int).Mul(big.NewInt(500000), den)
	if num.Cmp(cap) > 0 {
		num = cap
	}
	div := new(big.Int).Mul(den, big.NewInt(1000000))
	n := new(big.Int).Mul(v, num)
	n.Quo(n, div)
	if n.Sign() == 0 {
		return "", errors.New("collateral rounds to zero")
	}
	return n.String(), nil
}
func validateEndpoints(cfg Config, p PaymentTerms) error {
	if p.ID == "" || p.Source == p.Destination || p.Source == cfg.Manager || p.Destination == cfg.Manager {
		return errors.New("invalid payment route")
	}
	if _, ok := cfg.Committees[p.Source]; !ok {
		return errors.New("unknown source")
	}
	if _, ok := cfg.Committees[p.Destination]; !ok {
		return errors.New("unknown destination")
	}
	for _, a := range []string{p.Sender, p.Recipient} {
		if a == "" || cfg.AccountKeys[a] == "" {
			return errors.New("unregistered payment actor")
		}
	}
	if !home(cfg, p.Source, p.Sender) || !home(cfg, p.Destination, p.Recipient) {
		return errors.New("payment actor is not in the claimed home shard")
	}
	if p.Nonce == ^uint64(0) {
		return errors.New("sender nonce exhausted")
	}
	_, e := positive(p.Value)
	return e
}
func validateTerms(cfg Config, p PaymentTerms) error {
	if err := validateEndpoints(cfg, p); err != nil {
		return err
	}
	if p.Broker == "" || cfg.AccountKeys[p.Broker] == "" {
		return errors.New("unregistered broker actor")
	}
	if !home(cfg, p.Source, p.Broker) || !home(cfg, p.Destination, p.Broker) {
		return errors.New("broker needs funded accounts in both transaction shards")
	}
	if p.Sender == p.Broker || p.Recipient == p.Broker {
		return errors.New("broker cannot also be a payment endpoint")
	}
	return nil
}
func home(cfg Config, domain, account string) bool {
	_, ok := cfg.Genesis[domain][account]
	return ok
}
func nonceClaim(p PaymentTerms) string {
	// JSON tuple avoids delimiter collisions in arbitrary actor identifiers.
	return Hash([]interface{}{p.Source, p.Sender, p.Nonce})
}
func fundingClaim(domain, id string) string { return Hash([]string{domain, id}) }
func termsEqual(a, b PaymentTerms) bool     { return a == b }
func proof(cfg Config, c Command, id, domain, event string) (Event, error) {
	var found *Event
	for _, p := range c.Proofs {
		if e := VerifyCertificate(cfg, p); e != nil {
			return Event{}, e
		}
		if p.Entry.Domain == domain && p.Entry.Event.Type == event && p.Entry.Event.ID == id {
			if found != nil {
				return Event{}, errors.New("ambiguous proof")
			}
			v := p.Entry.Event
			found = &v
		}
	}
	if found == nil {
		return Event{}, fmt.Errorf("missing %s proof from %s", event, domain)
	}
	return *found, nil
}
func boundProof(cfg Config, c Command, p PaymentTerms, domain, event string) (Event, error) {
	e, err := proof(cfg, c, p.ID, domain, event)
	if err != nil {
		return e, err
	}
	if e.Payment == nil || !termsEqual(*e.Payment, p) {
		return e, errors.New("proof payment binding mismatch")
	}
	return e, nil
}

// The source binds a waiting duration, not an absolute destination deadline.
// Shards have independent logical clocks; the destination starts that exact
// certified duration when it arms the confirmed source payment.
func sourceTiming(e Event) error {
	if e.TimeoutTicks == 0 {
		return errors.New("source confirmation lacks a positive waiting duration")
	}
	if e.Deadline != 0 && (^uint64(0)-e.Timestamp < e.TimeoutTicks || e.Deadline != e.Timestamp+e.TimeoutTicks) {
		return errors.New("source confirmation has inconsistent absolute deadline")
	}
	return nil
}
func armedTiming(r PaymentRecord, clock uint64) error {
	if r.TimeoutTicks == 0 || ^uint64(0)-r.ArmedAt < r.TimeoutTicks || r.Deadline != r.ArmedAt+r.TimeoutTicks || clock < r.ArmedAt {
		return errors.New("invalid immutable destination waiting interval")
	}
	return nil
}
func terminalTiming(e Event) error {
	if e.TimeoutTicks == 0 || e.Deadline < e.TimeoutTicks {
		return errors.New("terminal proof lacks a valid waiting interval")
	}
	if e.Timestamp < e.Deadline-e.TimeoutTicks {
		return errors.New("terminal proof predates destination arming")
	}
	if e.Type == "paid" {
		if e.Timestamp >= e.Deadline {
			return errors.New("ordinary payment proof is at or after its deadline")
		}
		return nil
	}
	if e.Reason == "timeout" {
		if e.Timestamp < e.Deadline {
			return errors.New("timeout proof predates its deadline")
		}
	} else if e.Timestamp >= e.Deadline {
		return errors.New("non-timeout failure proof is at or after its deadline")
	}
	return nil
}
func payment(c Command) (PaymentTerms, error) {
	if c.Payment == nil {
		return PaymentTerms{}, errors.New("missing payment")
	}
	return *c.Payment, nil
}
func existing(s *State, p PaymentTerms) (PaymentRecord, error) {
	r, ok := s.Payments[p.ID]
	if !ok {
		return r, errors.New("unknown payment")
	}
	if !termsEqual(r.Terms, p) {
		return r, errors.New("payment ID reused with different terms")
	}
	return r, nil
}
func free(b Broker) (*big.Int, error) {
	d, e := amount(b.Deposit)
	if e != nil {
		return nil, e
	}
	h, e := amount(b.Held)
	if e != nil {
		return nil, e
	}
	if d.Cmp(h) < 0 {
		return nil, errors.New("collateral invariant violated")
	}
	return new(big.Int).Sub(d, h), nil
}
func release(s *State, p PaymentTerms, consume bool) error {
	b, ok := s.Brokers[p.Broker]
	if !ok {
		return errors.New("unknown broker")
	}
	h, e := amount(b.Held)
	if e != nil {
		return e
	}
	v, e := positive(p.Value)
	if e != nil {
		return e
	}
	if h.Cmp(v) < 0 {
		return errors.New("missing hold")
	}
	h.Sub(h, v)
	b.Held = h.String()
	if consume {
		d, e := amount(b.Deposit)
		if e != nil {
			return e
		}
		if d.Cmp(v) < 0 {
			return errors.New("insufficient collateral")
		}
		b.Deposit = d.Sub(d, v).String()
	}
	s.Brokers[p.Broker] = b
	return nil
}

// Apply clones before mutation. Every failed operation leaves the supplied
// state unchanged; the replica adapter persists only the returned state.
func (s *State) Apply(cfg Config, c Command) (*State, Event, error) {
	if c.Type == OpBatch {
		return ApplyBatch(cfg, s, c)
	}
	if len(c.Batch) != 0 {
		return nil, Event{}, errors.New("batch children require a batch envelope")
	}
	if c.ID == "" {
		return nil, Event{}, errors.New("missing command ID")
	}
	if _, ok := cfg.Committees[s.Domain]; !ok {
		return nil, Event{}, errors.New("unknown state domain")
	}
	if h, ok := s.CommandHashes[c.ID]; ok {
		if h != CommandHash(c) {
			return nil, Event{}, errors.New("command ID reused with different content")
		}
		n, err := s.clone()
		return n, s.Applied[c.ID], err
	}
	n, err := s.clone()
	if err != nil {
		return nil, Event{}, err
	}
	e, err := n.apply(cfg, c)
	if err != nil {
		return nil, Event{}, err
	}
	n.Applied[c.ID] = e
	n.CommandHashes[c.ID] = CommandHash(c)
	return n, e, nil
}
func (s *State) apply(cfg Config, c Command) (Event, error) {
	e := Event{ID: c.ID}
	manager := s.Domain == cfg.Manager
	if c.Type == OpTick {
		if err := VerifyActor(cfg, c, cfg.ClockAccount); err != nil {
			return e, err
		}
		if cfg.Consensus == "pbft-v3" {
			if c.Tick != 0 {
				return e, errors.New("PBFT time derives from finalized block timestamp")
			}
			e.Type = "ticked"
			return e, nil
		}
		if c.Tick <= s.Clock {
			return e, errors.New("clock must increase")
		}
		s.Clock = c.Tick
		e.Type = "ticked"
		return e, nil
	}
	if c.Type == OpFund {
		if manager {
			return e, errors.New("funding must debit a transaction shard")
		}
		if err := VerifyActor(cfg, c, c.BrokerID); err != nil {
			return e, err
		}
		if !home(cfg, s.Domain, c.BrokerID) {
			return e, errors.New("funding broker is not in this transaction shard")
		}
		if _, ok := s.Funding[c.ID]; ok {
			return e, errors.New("funding ID already used")
		}
		v, err := DepositFor(c.Liquid, cfg.InitialReputation, cfg.MaximumReputation, c.Gamma)
		if err != nil {
			return e, err
		}
		if c.Value != "" && c.Value != v {
			return e, errors.New("funding value differs from collateral formula")
		}
		available, err := balance(s, c.BrokerID)
		if err != nil {
			return e, err
		}
		liquid, _ := positive(c.Liquid)
		if available.Cmp(liquid) < 0 {
			return e, errors.New("declared liquid balance exceeds available funds")
		}
		if err = debit(s, c.BrokerID, v); err != nil {
			return e, err
		}
		s.Funding[c.ID] = FundingRecord{ID: c.ID, BrokerID: c.BrokerID, Value: v, Liquid: c.Liquid, Gamma: c.Gamma}
		e.Type = "funded"
		e.BrokerID = c.BrokerID
		e.Value = v
		e.Liquid = c.Liquid
		e.Gamma = c.Gamma
		return e, nil
	}
	if c.Type == OpRegister {
		if !manager {
			return e, errors.New("registration requires manager")
		}
		if err := VerifyActor(cfg, c, c.BrokerID); err != nil {
			return e, err
		}
		if _, ok := s.Brokers[c.BrokerID]; ok {
			return e, errors.New("broker already registered")
		}
		var f *Event
		var fundingDomain string
		for _, p := range c.Proofs {
			if err := VerifyCertificate(cfg, p); err != nil {
				return e, err
			}
			if p.Entry.Domain != cfg.Manager && p.Entry.Event.Type == "funded" && p.Entry.Event.BrokerID == c.BrokerID {
				if !home(cfg, p.Entry.Domain, c.BrokerID) {
					return e, errors.New("funding proof broker is outside its home shard")
				}
				if f != nil {
					return e, errors.New("ambiguous funding proof")
				}
				x := p.Entry.Event
				f = &x
				fundingDomain = p.Entry.Domain
			}
		}
		if f == nil || f.BrokerID != c.BrokerID {
			return e, errors.New("missing or mismatched funding proof")
		}
		v, err := DepositFor(f.Liquid, cfg.InitialReputation, cfg.MaximumReputation, f.Gamma)
		if err != nil {
			return e, err
		}
		if v != f.Value {
			return e, errors.New("invalid certified collateral amount")
		}
		if s.ImportedFunding[fundingClaim(fundingDomain, f.ID)] {
			return e, errors.New("funding already imported")
		}
		s.Brokers[c.BrokerID] = Broker{ID: c.BrokerID, Deposit: v, Held: "0", Liquid: f.Liquid, Reputation: cfg.InitialReputation, Gamma: f.Gamma}
		s.ImportedFunding[fundingClaim(fundingDomain, f.ID)] = true
		e = *f
		e.Type = "registered"
		return e, nil
	}
	p, err := payment(c)
	if err != nil {
		return e, err
	}
	if c.Type == OpTransfer {
		if manager || p.ID == "" || p.Source != s.Domain || p.Destination != s.Domain || p.Broker != "" || cfg.AccountKeys[p.Recipient] == "" || !home(cfg, s.Domain, p.Sender) || !home(cfg, s.Domain, p.Recipient) {
			return e, errors.New("invalid direct transfer route")
		}
		if err = VerifyActor(cfg, c, p.Sender); err != nil {
			return e, err
		}
		if _, ok := s.Payments[p.ID]; ok {
			return e, errors.New("direct payment already exists")
		}
		if p.Nonce != s.Nonces[p.Sender] {
			return e, errors.New("sender nonce mismatch")
		}
		if p.Nonce == ^uint64(0) {
			return e, errors.New("sender nonce exhausted")
		}
		if err = transfer(s, p.Sender, p.Recipient, p.Value); err != nil {
			return e, err
		}
		s.Nonces[p.Sender]++
		s.Payments[p.ID] = PaymentRecord{Terms: p, Status: "transferred"}
		e.ID = p.ID
		e.Payment = &p
		e.Type = "transferred"
		return e, nil
	}
	if c.Type == OpUnavailable {
		if !manager || p.Broker != "" {
			return e, errors.New("unavailability requires manager and no selected broker")
		}
		if err = validateEndpoints(cfg, p); err != nil {
			return e, err
		}
		if err = VerifyActor(cfg, c, p.Sender); err != nil {
			return e, err
		}
		if _, ok := s.Payments[p.ID]; ok {
			return e, errors.New("payment already exists")
		}
		if _, ok := s.Brokers[p.Sender]; ok {
			return e, errors.New("broker cannot also be a payment endpoint")
		}
		if _, ok := s.Brokers[p.Recipient]; ok {
			return e, errors.New("broker cannot also be a payment endpoint")
		}
		if _, err = SelectBroker(s, cfg, p.Value); !errors.Is(err, ErrNoEligibleBroker) {
			if err == nil {
				return e, errors.New("eligible broker exists")
			}
			return e, err
		}
		// Denial is a certified observation, not a spend authorization. It must
		// not reserve collateral, consume a nonce, or authorize a source debit.
		s.Payments[p.ID] = PaymentRecord{Terms: p, Status: "unavailable"}
		e.ID, e.Payment, e.Type = p.ID, &p, "unavailable"
		return e, nil
	}
	if err = validateTerms(cfg, p); err != nil {
		return e, err
	}
	e.Payment = &p
	e.ID = p.ID
	switch c.Type {
	case OpReserve:
		if !manager {
			return e, errors.New("reservation requires manager")
		}
		if err = VerifyActor(cfg, c, p.Sender); err != nil {
			return e, err
		}
		if _, ok := s.Payments[p.ID]; ok {
			return e, errors.New("payment already exists")
		}
		if _, ok := s.NonceClaims[nonceClaim(p)]; ok {
			return e, errors.New("source sender nonce already reserved")
		}
		b, ok := s.Brokers[p.Broker]
		if !ok {
			return e, errors.New("unknown broker")
		}
		if b.Reputation < cfg.MinimumReputation {
			return e, errors.New("broker reputation below threshold")
		}
		f, err := free(b)
		if err != nil {
			return e, err
		}
		v, _ := positive(p.Value)
		if f.Cmp(v) < 0 {
			return e, errors.New("insufficient free collateral")
		}
		selected, err := SelectBroker(s, cfg, p.Value)
		if err != nil {
			return e, err
		}
		if selected != p.Broker {
			return e, errors.New("broker differs from manager selection policy")
		}
		h, _ := amount(b.Held)
		b.Held = h.Add(h, v).String()
		s.Brokers[p.Broker] = b
		s.Payments[p.ID] = PaymentRecord{Terms: p, Status: "reserved"}
		s.NonceClaims[nonceClaim(p)] = p.ID
		e.Type = "reserved"
	case OpSourcePay, OpSourceCancel:
		if s.Domain != p.Source {
			return e, errors.New("wrong source domain")
		}
		if err = VerifyActor(cfg, c, p.Sender); err != nil {
			return e, err
		}
		if _, err = boundProof(cfg, c, p, cfg.Manager, "reserved"); err != nil {
			return e, err
		}
		if _, ok := s.Payments[p.ID]; ok {
			return e, errors.New("source payment already terminal")
		}
		if p.Nonce != s.Nonces[p.Sender] {
			return e, errors.New("sender nonce mismatch")
		}
		if p.Nonce == ^uint64(0) {
			return e, errors.New("sender nonce exhausted")
		}
		status := "source_cancelled"
		if c.Type == OpSourcePay {
			if err = VerifyBrokerActor(cfg, c, p.Broker); err != nil {
				return e, err
			}
			if cfg.TimeoutTicks == 0 {
				return e, errors.New("invalid source waiting duration")
			}
			if err = transfer(s, p.Sender, p.Broker, p.Value); err != nil {
				return e, err
			}
			status = "source_paid"
			e.Timestamp = s.Clock
			e.TimeoutTicks = cfg.TimeoutTicks
			if cfg.Consensus == "pbft-v3" {
				if ^uint64(0)-s.Clock < cfg.TimeoutTicks {
					return e, errors.New("source deadline overflow")
				}
				e.Deadline = s.Clock + cfg.TimeoutTicks
			}
		}
		s.Nonces[p.Sender]++
		s.Payments[p.ID] = PaymentRecord{Terms: p, Status: status}
		e.Type = status
	case OpArm:
		if s.Domain != p.Destination {
			return e, errors.New("wrong destination domain")
		}
		source, err := boundProof(cfg, c, p, p.Source, "source_paid")
		if err != nil {
			return e, err
		}
		if err = sourceTiming(source); err != nil {
			return e, err
		}
		if _, ok := s.Payments[p.ID]; ok {
			return e, errors.New("destination payment already exists")
		}
		if ^uint64(0)-s.Clock < source.TimeoutTicks {
			return e, errors.New("invalid timeout")
		}
		deadline, armedAt := s.Clock+source.TimeoutTicks, s.Clock
		if cfg.Consensus == "pbft-v3" {
			if source.Deadline == 0 {
				return e, errors.New("absolute source deadline required")
			}
			deadline, armedAt = source.Deadline, source.Timestamp
		}
		s.Payments[p.ID] = PaymentRecord{Terms: p, Status: "armed", Deadline: deadline, TimeoutTicks: source.TimeoutTicks, ArmedAt: armedAt}
		e.Type = "armed"
		e.Deadline = deadline
		e.Timestamp = s.Clock
		e.TimeoutTicks = source.TimeoutTicks
	case OpAttempt:
		if s.Domain != p.Destination {
			return e, errors.New("wrong destination domain")
		}
		if err = VerifyActor(cfg, c, p.Broker); err != nil {
			return e, err
		}
		r, err := existing(s, p)
		if err != nil {
			return e, err
		}
		if r.Status != "armed" {
			return e, errors.New("destination already terminal")
		}
		if err = armedTiming(r, s.Clock); err != nil {
			return e, err
		}
		if c.Attempt == nil {
			return e, errors.New("missing broker attempt")
		}
		if s.Clock >= r.Deadline {
			r.Status = "closed"
			r.Reason = "timeout"
		} else if c.Attempt.Recipient != p.Recipient {
			r.Status = "closed"
			r.Reason = "wrong_receiver"
		} else if c.Attempt.Value != p.Value {
			r.Status = "closed"
			r.Reason = "wrong_value"
		} else if err = transfer(s, p.Broker, p.Recipient, p.Value); err != nil {
			r.Status = "closed"
			r.Reason = "insufficient_liquidity"
		} else {
			r.Status = "paid"
		}
		s.Payments[p.ID] = r
		e.Type = r.Status
		e.Reason = r.Reason
		e.Deadline = r.Deadline
		e.Timestamp = s.Clock
		e.TimeoutTicks = r.TimeoutTicks
	case OpClose:
		if s.Domain != p.Destination {
			return e, errors.New("wrong destination domain")
		}
		r, err := existing(s, p)
		if err != nil {
			return e, err
		}
		if r.Status != "armed" {
			return e, errors.New("destination already terminal")
		}
		if err = armedTiming(r, s.Clock); err != nil {
			return e, err
		}
		if s.Clock < r.Deadline {
			return e, errors.New("payment deadline not reached")
		}
		r.Status = "closed"
		r.Reason = "timeout"
		s.Payments[p.ID] = r
		e.Type = "closed"
		e.Reason = r.Reason
		e.Deadline = r.Deadline
		e.Timestamp = s.Clock
		e.TimeoutTicks = r.TimeoutTicks
	case OpFinish:
		if !manager {
			return e, errors.New("finish requires manager")
		}
		r, err := existing(s, p)
		if err != nil {
			return e, err
		}
		if r.Status != "reserved" {
			return e, errors.New("manager payment already settled")
		}
		paid, err := boundProof(cfg, c, p, p.Destination, "paid")
		if err != nil {
			return e, err
		}
		if err = terminalTiming(paid); err != nil {
			return e, err
		}
		if err = release(s, p, false); err != nil {
			return e, err
		}
		b := s.Brokers[p.Broker]
		if cfg.Reward < 0 || cfg.MaximumReputation <= 0 {
			return e, errors.New("invalid reward parameters")
		}
		if b.Reputation > int64(^uint64(0)>>1)-cfg.Reward {
			return e, errors.New("reputation overflow")
		}
		b.Reputation += cfg.Reward
		s.Brokers[p.Broker] = b
		r.Status = "finished"
		r.Deadline, r.TimeoutTicks, r.ArmedAt = paid.Deadline, paid.TimeoutTicks, paid.Deadline-paid.TimeoutTicks
		s.Payments[p.ID] = r
		e.Type = "finished"
		e.Deadline, e.TimeoutTicks, e.Timestamp = r.Deadline, r.TimeoutTicks, s.Clock
	case OpCompensate:
		if !manager {
			return e, errors.New("compensation requires manager")
		}
		r, err := existing(s, p)
		if err != nil {
			return e, err
		}
		if r.Status != "reserved" {
			return e, errors.New("manager payment already settled")
		}
		closure, err := boundProof(cfg, c, p, p.Destination, "closed")
		if err != nil {
			return e, err
		}
		source, err := boundProof(cfg, c, p, p.Source, "source_paid")
		if err != nil {
			return e, err
		}
		if err = sourceTiming(source); err != nil {
			return e, err
		}
		if err = terminalTiming(closure); err != nil {
			return e, err
		}
		if closure.TimeoutTicks != source.TimeoutTicks {
			return e, errors.New("closure waiting duration differs from source confirmation")
		}
		if source.Deadline != 0 && closure.Deadline != source.Deadline {
			return e, errors.New("closure changed source deadline")
		}
		if closure.Reason != "timeout" && closure.Reason != "wrong_receiver" && closure.Reason != "wrong_value" && closure.Reason != "insufficient_liquidity" {
			return e, errors.New("unknown certified failure reason")
		}
		if err = release(s, p, true); err != nil {
			return e, err
		}
		if cfg.Penalty < 0 {
			return e, errors.New("invalid reputation penalty")
		}
		b := s.Brokers[p.Broker]
		if b.Reputation < cfg.Penalty {
			b.Reputation = 0
		} else {
			b.Reputation -= cfg.Penalty
		}
		s.Brokers[p.Broker] = b
		s.Outbox[p.ID] = Obligation{Payment: p, Value: p.Value}
		r.Status = "compensation_authorized"
		r.Reason = closure.Reason
		r.Deadline, r.TimeoutTicks, r.ArmedAt = closure.Deadline, closure.TimeoutTicks, closure.Deadline-closure.TimeoutTicks
		s.Payments[p.ID] = r
		e.Type = "compensation_authorized"
		e.Value = p.Value
		e.Reason = r.Reason
		e.Deadline, e.TimeoutTicks, e.Timestamp = r.Deadline, r.TimeoutTicks, s.Clock
	case OpDeliver:
		if s.Domain != p.Destination {
			return e, errors.New("wrong destination domain")
		}
		r, err := existing(s, p)
		if err != nil {
			return e, err
		}
		if r.Status != "closed" {
			return e, errors.New("destination not closed or already compensated")
		}
		authorization, err := boundProof(cfg, c, p, cfg.Manager, "compensation_authorized")
		if err != nil {
			return e, err
		}
		if authorization.Value != p.Value || authorization.Reason != r.Reason || authorization.Deadline != r.Deadline || authorization.TimeoutTicks != r.TimeoutTicks {
			return e, errors.New("compensation authorization mismatch")
		}
		if err = credit(s, p.Recipient, p.Value); err != nil {
			return e, err
		}
		r.Status = "compensated"
		s.Payments[p.ID] = r
		e.Type = "compensated"
		e.Value = p.Value
		e.Reason = r.Reason
		e.Deadline, e.TimeoutTicks, e.Timestamp = r.Deadline, r.TimeoutTicks, s.Clock
	case OpAck:
		if !manager {
			return e, errors.New("ack requires manager")
		}
		r, err := existing(s, p)
		if err != nil {
			return e, err
		}
		if r.Status != "compensation_authorized" {
			return e, errors.New("manager payment not awaiting compensation ACK")
		}
		receipt, err := boundProof(cfg, c, p, p.Destination, "compensated")
		if err != nil {
			return e, err
		}
		if receipt.Value != p.Value || receipt.Reason != r.Reason || receipt.Deadline != r.Deadline || receipt.TimeoutTicks != r.TimeoutTicks {
			return e, errors.New("ACK amount mismatch")
		}
		o, ok := s.Outbox[p.ID]
		if !ok || o.Acked {
			return e, errors.New("missing or acknowledged outbox")
		}
		o.Acked = true
		s.Outbox[p.ID] = o
		r.Status = "acked"
		s.Payments[p.ID] = r
		e.Type = "acked"
		e.Deadline, e.TimeoutTicks, e.Timestamp = r.Deadline, r.TimeoutTicks, s.Clock
	case OpCancel:
		if !manager {
			return e, errors.New("cancel requires manager")
		}
		r, err := existing(s, p)
		if err != nil {
			return e, err
		}
		if r.Status != "reserved" {
			return e, errors.New("manager payment already settled")
		}
		if _, err = boundProof(cfg, c, p, p.Source, "source_cancelled"); err != nil {
			return e, err
		}
		if err = release(s, p, false); err != nil {
			return e, err
		}
		r.Status = "cancelled"
		s.Payments[p.ID] = r
		e.Type = "cancelled"
	default:
		return e, fmt.Errorf("unknown command type %s", c.Type)
	}
	return e, nil
}

// ErrNoEligibleBroker means valid broker records have insufficient reputation
// or free collateral. It is distinct from malformed-state validation errors.
var ErrNoEligibleBroker = errors.New("no eligible broker with free collateral")

// SelectBroker chooses highest reputation, then broker ID, as the explicit
// reference baseline policy. Thesis-specific selection belongs to a later mode.
func SelectBroker(s *State, cfg Config, value string) (string, error) {
	if s.Domain != cfg.Manager {
		return "", errors.New("broker selection requires manager")
	}
	v, e := positive(value)
	if e != nil {
		return "", e
	}
	ids := []string{}
	for id := range s.Brokers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	selected := ""
	var rep int64
	for _, id := range ids {
		b := s.Brokers[id]
		if b.Reputation < cfg.MinimumReputation {
			continue
		}
		f, e := free(b)
		if e != nil {
			return "", e
		}
		if f.Cmp(v) < 0 {
			continue
		}
		if selected == "" || b.Reputation > rep {
			selected = id
			rep = b.Reputation
		}
	}
	if selected == "" {
		return "", ErrNoEligibleBroker
	}
	return selected, nil
}

// TotalConserved counts backed value across distinct shard states. A funding
// debit stays in flight until manager import; a consumed deposit stays in flight
// until destination credit, including the delivery-before-ACK crash boundary.
func TotalConserved(states map[string]*State) (*big.Int, error) {
	total := new(big.Int)
	seenDomains := map[string]bool{}
	imported := map[string]bool{}
	delivered := map[string]PaymentTerms{}
	for domain, s := range states {
		if s == nil || s.Domain != domain || seenDomains[s.Domain] {
			return nil, errors.New("invalid or duplicate shard state")
		}
		seenDomains[s.Domain] = true
		for id, yes := range s.ImportedFunding {
			if yes {
				if imported[id] {
					return nil, errors.New("duplicate imported funding")
				}
				imported[id] = true
			}
		}
		for id, p := range s.Payments {
			if p.Status == "compensated" {
				if _, ok := delivered[id]; ok {
					return nil, errors.New("duplicate compensation destination")
				}
				delivered[id] = p.Terms
			}
		}
	}
	add := func(value string) error {
		v, e := amount(value)
		if e != nil {
			return e
		}
		total.Add(total, v)
		return nil
	}
	for _, s := range states {
		for _, value := range s.Accounts {
			if e := add(value); e != nil {
				return nil, e
			}
		}
		for _, b := range s.Brokers {
			if _, e := free(b); e != nil {
				return nil, e
			}
			if e := add(b.Deposit); e != nil {
				return nil, e
			}
		}
		for id, f := range s.Funding {
			if !imported[fundingClaim(s.Domain, id)] {
				if e := add(f.Value); e != nil {
					return nil, e
				}
			}
		}
		for id, o := range s.Outbox {
			if p, ok := delivered[id]; ok {
				if !termsEqual(p, o.Payment) || o.Value != p.Value {
					return nil, errors.New("outbox destination binding mismatch")
				}
				continue
			}
			if o.Acked {
				return nil, errors.New("acknowledged outbox lacks destination credit")
			}
			if e := add(o.Value); e != nil {
				return nil, e
			}
		}
	}
	return total, nil
}
