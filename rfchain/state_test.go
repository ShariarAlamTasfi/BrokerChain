package rfchain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"
)

type harness struct {
	t        *testing.T
	cfg      Config
	states   map[string]*State
	keys     map[string]ed25519.PrivateKey
	members  map[string]map[string]ed25519.PrivateKey
	sequence int
}

func keyFor(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("rfchain-test-" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}
func fixture(t *testing.T) *harness {
	h := &harness{t: t, states: map[string]*State{}, keys: map[string]ed25519.PrivateKey{}, members: map[string]map[string]ed25519.PrivateKey{}}
	h.cfg = Config{Network: "test", Manager: "MS0", Committees: map[string]Committee{}, AccountKeys: map[string]string{}, Genesis: map[string]map[string]string{"TS0": {"alice": "1000", "broker": "200", "mallory": "0"}, "TS1": {"bob": "0", "broker": "200", "mallory": "0"}}, TimeoutTicks: 8, InitialReputation: 100, MaximumReputation: 100, MinimumReputation: 60, Reward: 1, Penalty: 5, ClockAccount: "clock"}
	for _, name := range []string{"alice", "bob", "broker", "mallory", "clock"} {
		k := keyFor(name)
		h.keys[name] = k
		h.cfg.AccountKeys[name] = hex.EncodeToString(k.Public().(ed25519.PublicKey))
	}
	for _, domain := range []string{"MS0", "TS0", "TS1"} {
		h.members[domain] = map[string]ed25519.PrivateKey{}
		committee := Committee{}
		for i := 0; i < 4; i++ {
			id := fmt.Sprintf("%s-n%d", domain, i)
			key := keyFor(id)
			h.members[domain][id] = key
			committee.Members = append(committee.Members, Member{ID: id, PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey))})
		}
		h.cfg.Committees[domain] = committee
	}
	for domain := range h.cfg.Committees {
		h.states[domain] = NewState(h.cfg, domain)
	}
	return h
}
func (h *harness) command(kind string, p *PaymentTerms, actor string, proofs ...Certificate) Command {
	h.sequence++
	return Command{ID: fmt.Sprintf("op-%d", h.sequence), Type: kind, Payment: p, Actor: actor, Proofs: proofs}
}
func (h *harness) certificate(domain string, c Command, e Event) Certificate {
	h.t.Helper()
	entry := Entry{Network: h.cfg.Network, Domain: domain, Height: uint64(h.sequence + 1), Previous: Hash("fixture-parent"), Timestamp: uint64(h.sequence + 1), CommandHash: CommandHash(c), StateRoot: h.states[domain].Root(), Event: e}
	block, err := NewBlockProof(entry, c)
	if err != nil {
		h.t.Fatalf("construct %s block proof: %v", c.Type, err)
	}
	cert := Certificate{Phase: "final", Entry: entry, Block: block}
	for _, m := range h.cfg.Committees[domain].Members[:3] {
		cert.Signatures = append(cert.Signatures, SignBlockHeader(block.Header, m.ID, h.members[domain][m.ID]))
	}
	return cert
}
func (h *harness) apply(domain string, c Command) (Command, Certificate) {
	h.t.Helper()
	if c.Actor != "" {
		SignCommand(&c, h.keys[c.Actor])
	}
	if c.Type == OpSourcePay && c.Payment != nil {
		SignBrokerCommand(&c, h.keys[c.Payment.Broker])
	}
	next, e, err := h.states[domain].Apply(h.cfg, c)
	if err != nil {
		h.t.Fatalf("%s on %s: %v", c.Type, domain, err)
	}
	h.states[domain] = next
	return c, h.certificate(domain, c, e)
}
func (h *harness) reject(domain string, c Command) {
	h.t.Helper()
	if c.Actor != "" && c.Signature == "" {
		SignCommand(&c, h.keys[c.Actor])
	}
	if c.Type == OpSourcePay && c.Payment != nil && c.BrokerSignature == "" {
		SignBrokerCommand(&c, h.keys[c.Payment.Broker])
	}
	h.rejectExact(domain, c)
}
func (h *harness) rejectExact(domain string, c Command) {
	h.t.Helper()
	root := h.states[domain].Root()
	next, _, err := h.states[domain].Apply(h.cfg, c)
	if err == nil {
		h.t.Fatalf("expected rejection of %s", c.Type)
	}
	if next != nil || root != h.states[domain].Root() {
		h.t.Fatalf("failed operation mutated %s state", domain)
	}
}
func (h *harness) total(want string) {
	h.t.Helper()
	got, err := TotalConserved(h.states)
	if err != nil {
		h.t.Fatal(err)
	}
	if got.String() != want {
		h.t.Fatalf("conservation: got %s want %s", got, want)
	}
}
func (h *harness) register() {
	f := h.command(OpFund, nil, "broker")
	f.BrokerID = "broker"
	f.Liquid = "200"
	_, fc := h.apply("TS0", f)
	h.total("1400")
	r := h.command(OpRegister, nil, "broker", fc)
	r.BrokerID = "broker"
	h.apply("MS0", r)
	h.total("1400")
}
func terms(id, value string, nonce uint64) *PaymentTerms {
	return &PaymentTerms{ID: id, Source: "TS0", Destination: "TS1", Sender: "alice", Recipient: "bob", Broker: "broker", Value: value, Nonce: nonce}
}
func (h *harness) start(p *PaymentTerms) (Certificate, Certificate) {
	_, reservation := h.apply("MS0", h.command(OpReserve, p, "alice"))
	_, source := h.apply("TS0", h.command(OpSourcePay, p, "alice", reservation))
	h.apply("TS1", h.command(OpArm, p, "", source))
	return reservation, source
}
func (h *harness) tick(domain string, tick uint64) {
	c := h.command(OpTick, nil, "clock")
	c.Tick = tick
	h.apply(domain, c)
}
func (h *harness) attempt(p *PaymentTerms, to, value string) (Command, Certificate) {
	c := h.command(OpAttempt, p, "broker")
	c.Attempt = &Attempt{Recipient: to, Value: value}
	return h.apply("TS1", c)
}

func TestFundedRegistrationAndConcurrentCollateralReservation(t *testing.T) {
	h := fixture(t)
	h.register()
	if got := h.states["MS0"].Brokers["broker"].Deposit; got != "100" {
		t.Fatal(got)
	}
	p := terms("p1", "70", 0)
	h.apply("MS0", h.command(OpReserve, p, "alice"))
	h.reject("MS0", h.command(OpReserve, terms("p2", "70", 1), "alice"))
	if h.states["MS0"].Brokers["broker"].Held != "70" {
		t.Fatal("oversubscribed hold")
	}
	h.total("1400")
}
func TestDeclaredLiquidMustBeBackedAndFundingProofCannotMint(t *testing.T) {
	h := fixture(t)
	fund := h.command(OpFund, nil, "broker")
	fund.BrokerID = "broker"
	fund.Liquid = "400"
	h.reject("TS0", fund)
	fund = h.command(OpFund, nil, "broker")
	fund.BrokerID = "broker"
	fund.Liquid = "200"
	_, fc := h.apply("TS0", fund)
	fc.Entry.Event.Value = "101"
	reg := h.command(OpRegister, nil, "broker", fc)
	reg.BrokerID = "broker"
	h.reject("MS0", reg)
	h.total("1400")
}

func TestFundingIDsAreScopedToTheirSourceShard(t *testing.T) {
	h := fixture(t)
	h.keys["broker-two"] = keyFor("broker-two")
	h.cfg.AccountKeys["broker-two"] = hex.EncodeToString(h.keys["broker-two"].Public().(ed25519.PublicKey))
	h.cfg.Genesis["TS1"]["broker-two"] = "200"
	h.states["TS1"] = NewState(h.cfg, "TS1")
	for i, route := range []struct{ domain, broker string }{{"TS0", "broker"}, {"TS1", "broker-two"}} {
		fund := Command{ID: "same-local-funding-id", Type: OpFund, Actor: route.broker, BrokerID: route.broker, Liquid: "200"}
		_, proof := h.apply(route.domain, fund)
		reg := Command{ID: fmt.Sprintf("registration-%d", i), Type: OpRegister, Actor: route.broker, BrokerID: route.broker, Proofs: []Certificate{proof}}
		h.apply("MS0", reg)
	}
	if len(h.states["MS0"].ImportedFunding) != 2 || len(h.states["MS0"].Brokers) != 2 {
		t.Fatal("independent shard funding claims collided")
	}
	h.total("1600")
}
func TestOrdinaryPaymentReleasesHoldRewardsOnceAndReplaySafe(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("ordinary", "70", 0)
	_, source := h.start(p)
	_ = source
	attempt, paid := h.attempt(p, "bob", "70")
	finish := h.command(OpFinish, p, "", paid)
	finish, cert := h.apply("MS0", finish)
	if cert.Entry.Event.Type != "finished" {
		t.Fatal(cert.Entry.Event.Type)
	}
	if got := h.states["MS0"].Brokers["broker"]; got.Held != "0" || got.Deposit != "100" || got.Reputation != 101 {
		t.Fatalf("broker settlement %+v", got)
	}
	for _, x := range []struct {
		domain string
		c      Command
	}{{"TS1", attempt}, {"MS0", finish}} {
		old := h.states[x.domain].Root()
		next, e, err := h.states[x.domain].Apply(h.cfg, x.c)
		if err != nil || next.Root() != old || e.ID != p.ID {
			t.Fatal("identical replay changed state", err)
		}
	}
	h.reject("MS0", h.command(OpFinish, p, "", paid))
	h.reject("TS1", h.command(OpClose, p, ""))
	h.total("1400")
}
func TestFailuresCloseThenCompensateExactlyOnce(t *testing.T) {
	for _, reason := range []string{"wrong_value", "wrong_receiver", "timeout", "insufficient_liquidity"} {
		t.Run(reason, func(t *testing.T) {
			h := fixture(t)
			h.register()
			p := terms("failure", "70", 0)
			_, source := h.start(p)
			var closed Certificate
			if reason == "timeout" {
				h.reject("TS1", h.command(OpClose, p, ""))
				h.tick("TS1", 8)
				_, closed = h.apply("TS1", h.command(OpClose, p, ""))
			} else if reason == "wrong_value" {
				_, closed = h.attempt(p, "bob", "69")
			} else if reason == "wrong_receiver" {
				_, closed = h.attempt(p, "mallory", "70")
			} else {
				drain := &PaymentTerms{ID: "broker-drain", Source: "TS1", Destination: "TS1", Sender: "broker", Recipient: "mallory", Value: "190", Nonce: 0}
				h.apply("TS1", h.command(OpTransfer, drain, "broker"))
				_, closed = h.attempt(p, "bob", "70")
			}
			if closed.Entry.Event.Reason != reason {
				t.Fatalf("closure: %+v", closed.Entry.Event)
			}
			wantMallory := "0"
			if reason == "insufficient_liquidity" {
				wantMallory = "190"
			}
			if h.states["TS1"].Accounts["bob"] != "0" || h.states["TS1"].Accounts["mallory"] != wantMallory {
				t.Fatal("invalid attempt credited a recipient")
			}
			want := "1400"
			h.total(want)
			h.reject("MS0", h.command(OpCompensate, p, "", closed)) // source proof is required independently.
			comp, authorized := h.apply("MS0", h.command(OpCompensate, p, "", closed, source))
			h.total(want)
			b := h.states["MS0"].Brokers["broker"]
			if b.Deposit != "30" || b.Held != "0" || b.Reputation != 95 {
				t.Fatalf("slash %+v", b)
			}
			delivery, delivered := h.apply("TS1", h.command(OpDeliver, p, "", authorized))
			h.total(want) // delivered before ACK must not double count the funded outbox.
			ack, _ := h.apply("MS0", h.command(OpAck, p, "", delivered))
			h.total(want)
			if h.states["TS1"].Accounts["bob"] != "70" || !h.states["MS0"].Outbox[p.ID].Acked {
				t.Fatal("compensation incomplete")
			}
			late := h.command(OpAttempt, p, "broker")
			late.Attempt = &Attempt{Recipient: "bob", Value: "70"}
			h.reject("TS1", late)
			for _, x := range []struct {
				d string
				c Command
			}{{"MS0", comp}, {"TS1", delivery}, {"MS0", ack}} {
				old := h.states[x.d].Root()
				next, _, err := h.states[x.d].Apply(h.cfg, x.c)
				if err != nil || next.Root() != old {
					t.Fatal("replay repeated debit/credit", err)
				}
			}
			h.reject("MS0", h.command(OpCompensate, p, "", closed, source))
			h.reject("TS1", h.command(OpDeliver, p, "", authorized))
		})
	}
}
func TestSourceCancellationPreventsLateDebitAndReleasesHold(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("cancelled", "70", 0)
	_, reserved := h.apply("MS0", h.command(OpReserve, p, "alice"))
	before := h.states["TS0"].Accounts["alice"]
	_, cancelled := h.apply("TS0", h.command(OpSourceCancel, p, "alice", reserved))
	h.apply("MS0", h.command(OpCancel, p, "", cancelled))
	h.reject("TS0", h.command(OpSourcePay, p, "alice", reserved))
	if h.states["TS0"].Accounts["alice"] != before || h.states["TS0"].Nonces["alice"] != 1 || h.states["MS0"].Brokers["broker"].Held != "0" {
		t.Fatal("unsafe cancellation")
	}
	q := terms("reuse-nonce", "20", 0)
	h.reject("MS0", h.command(OpReserve, q, "alice"))
	h.total("1400")
}
func TestSourcePaymentPreventsCancellation(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("paid-first", "70", 0)
	reservation, _ := h.start(p)
	h.reject("TS0", h.command(OpSourceCancel, p, "alice", reservation))
	h.reject("MS0", h.command(OpCancel, p, ""))
	h.total("1400")
}
func TestCertificateQuorumIdentityContextAndPaymentBindings(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("proof", "70", 0)
	reserveCommand, reservation := h.apply("MS0", h.command(OpReserve, p, "alice"))
	t.Run("not enough signers", func(t *testing.T) {
		c := reservation
		c.Signatures = c.Signatures[:2]
		h.reject("TS0", h.command(OpSourcePay, p, "alice", c))
	})
	t.Run("duplicate signer", func(t *testing.T) {
		c := reservation
		c.Signatures = append([]Attestation{}, reservation.Signatures...)
		c.Signatures[2] = c.Signatures[0]
		h.reject("TS0", h.command(OpSourcePay, p, "alice", c))
	})
	t.Run("foreign network", func(t *testing.T) {
		c := reservation
		c.Entry.Network = "other"
		h.reject("TS0", h.command(OpSourcePay, p, "alice", c))
	})
	t.Run("altered terms", func(t *testing.T) {
		q := *p
		q.Value = "71"
		h.reject("TS0", h.command(OpSourcePay, &q, "alice", reservation))
	})
	t.Run("wrong committee", func(t *testing.T) {
		e := reservation.Entry.Event
		cert := h.certificate("TS1", reserveCommand, e)
		h.reject("TS0", h.command(OpSourcePay, p, "alice", cert))
	})
	t.Run("tampered event", func(t *testing.T) {
		c := reservation
		q := *p
		q.Recipient = "mallory"
		c.Entry.Event.Payment = &q
		h.reject("TS0", h.command(OpSourcePay, p, "alice", c))
	})
}
func TestSignatureCommandReplayBindingAndClockAuthorization(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("auth", "70", 0)
	reserve := h.command(OpReserve, p, "alice")
	SignCommand(&reserve, h.keys["mallory"])
	h.reject("MS0", reserve)
	reserve = h.command(OpReserve, p, "alice")
	reserve, _ = h.apply("MS0", reserve)
	reserve.Payment = terms("auth", "71", 0)
	SignCommand(&reserve, h.keys["alice"])
	h.reject("MS0", reserve)
	c := h.command(OpTick, nil, "mallory")
	c.Tick = 8
	h.reject("TS1", c)
	h.tick("TS1", 8)
	c = h.command(OpTick, nil, "clock")
	c.Tick = 8
	h.reject("TS1", c)
}
func TestTimeoutBoundaryAndLateValidAttemptCloses(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("late", "70", 0)
	h.start(p)
	h.tick("TS1", 7)
	h.reject("TS1", h.command(OpClose, p, ""))
	h.tick("TS1", 8)
	_, closed := h.attempt(p, "bob", "70")
	if closed.Entry.Event.Type != "closed" || closed.Entry.Event.Reason != "timeout" || h.states["TS1"].Accounts["bob"] != "0" {
		t.Fatal("late payout passed deadline")
	}
}
func TestDirectTransferStrictNonceAndAtomicInsufficientFunds(t *testing.T) {
	h := fixture(t)
	p := &PaymentTerms{ID: "direct", Source: "TS0", Destination: "TS0", Sender: "alice", Recipient: "mallory", Value: "300", Nonce: 0}
	cmd, _ := h.apply("TS0", h.command(OpTransfer, p, "alice"))
	if h.states["TS0"].Accounts["alice"] != "700" || h.states["TS0"].Accounts["mallory"] != "300" {
		t.Fatal("direct balances")
	}
	q := *p
	q.ID = "second"
	h.reject("TS0", h.command(OpTransfer, &q, "alice"))
	q.Nonce = 1
	q.Value = "701"
	h.reject("TS0", h.command(OpTransfer, &q, "alice"))
	next, _, err := h.states["TS0"].Apply(h.cfg, cmd)
	if err != nil || next.Root() != h.states["TS0"].Root() {
		t.Fatal("direct replay")
	}
	h.total("1400")
}
func TestBigIntegerAmountsRemainExact(t *testing.T) {
	h := fixture(t)
	large := "10000000000000000000000000000000000000000"
	h.cfg.Genesis["TS0"]["alice"] = large
	h.cfg.Genesis["TS0"]["broker"] = large
	h.cfg.Genesis["TS1"]["broker"] = large
	for domain := range h.states {
		h.states[domain] = NewState(h.cfg, domain)
	}
	f := h.command(OpFund, nil, "broker")
	f.BrokerID = "broker"
	f.Liquid = large
	_, fc := h.apply("TS0", f)
	r := h.command(OpRegister, nil, "broker", fc)
	r.BrokerID = "broker"
	h.apply("MS0", r)
	p := terms("big", "700000000000000000000000000000000000001", 0)
	h.start(p)
	_, paid := h.attempt(p, "bob", p.Value)
	h.apply("MS0", h.command(OpFinish, p, "", paid))
	want, _ := new(big.Int).SetString(large, 10)
	want.Mul(want, big.NewInt(3))
	h.total(want.String())
	if h.states["TS1"].Accounts["bob"] != p.Value {
		t.Fatal("large amount truncated")
	}
}
func TestCollateralFormulaFloorCapAndReputationAboveRmax(t *testing.T) {
	for _, tc := range []struct {
		liquid string
		r, g   int64
		want   string
	}{{"201", 100, 0, "100"}, {"1000", 60, 0, "460"}, {"1000", 60, 500000, "500"}, {"1000", 150, 0, "500"}} {
		got, e := DepositFor(tc.liquid, tc.r, 100, tc.g)
		if e != nil || got != tc.want {
			t.Fatalf("DepositFor %+v = %s %v", tc, got, e)
		}
	}
	for _, tc := range []struct {
		liquid    string
		r, max, g int64
	}{{"1", 100, 100, 0}, {"-1", 100, 100, 0}, {"01", 100, 100, 0}, {"200", 100, 0, 0}, {"200", 100, 100, -1}} {
		if _, e := DepositFor(tc.liquid, tc.r, tc.max, tc.g); e == nil {
			t.Fatal("invalid collateral accepted", tc)
		}
	}
}
func TestBrokerSelectionEligibilityCapacityAndDeterminism(t *testing.T) {
	h := fixture(t)
	s := h.states["MS0"]
	s.Brokers["z"] = Broker{ID: "z", Deposit: "100", Held: "30", Reputation: 90}
	s.Brokers["a"] = Broker{ID: "a", Deposit: "100", Held: "0", Reputation: 90}
	s.Brokers["b"] = Broker{ID: "b", Deposit: "100", Held: "0", Reputation: 59}
	s.Brokers["c"] = Broker{ID: "c", Deposit: "100", Held: "50", Reputation: 100}
	id, e := SelectBroker(s, h.cfg, "70")
	if e != nil || id != "a" {
		t.Fatal("selection", id, e)
	}
	if _, e = SelectBroker(s, h.cfg, "101"); e == nil {
		t.Fatal("selected without capacity")
	}
}

func TestPermanentNonceClaimPreventsDuplicateIDsBeforeAndAfterSettlement(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("claimed", "20", 0)
	_, reserved := h.apply("MS0", h.command(OpReserve, p, "alice"))
	h.reject("MS0", h.command(OpReserve, terms("duplicate-id", "20", 0), "alice"))
	_, cancelled := h.apply("TS0", h.command(OpSourceCancel, p, "alice", reserved))
	h.apply("MS0", h.command(OpCancel, p, "", cancelled))
	h.reject("MS0", h.command(OpReserve, terms("after-cancel", "20", 0), "alice"))
	if h.states["MS0"].NonceClaims[nonceClaim(*p)] != p.ID {
		t.Fatal("settlement forgot nonce claim")
	}
	h.apply("MS0", h.command(OpReserve, terms("next-nonce", "20", 1), "alice"))
	h.total("1400")
}

func TestHomeShardAndBrokerEndpointRules(t *testing.T) {
	for _, scenario := range []string{"sender-home", "recipient-home", "broker-source-home", "broker-destination-home", "broker-sender", "broker-recipient"} {
		t.Run(scenario, func(t *testing.T) {
			h := fixture(t)
			h.register()
			p := terms(scenario, "20", 0)
			switch scenario {
			case "sender-home":
				p.Sender = "bob"
			case "recipient-home":
				p.Recipient = "alice"
			case "broker-source-home":
				delete(h.cfg.Genesis["TS0"], "broker")
			case "broker-destination-home":
				delete(h.cfg.Genesis["TS1"], "broker")
			case "broker-sender":
				p.Sender = "broker"
			case "broker-recipient":
				p.Recipient = "broker"
			}
			h.reject("MS0", h.command(OpReserve, p, p.Sender))
			h.total("1400")
		})
	}
	h := fixture(t)
	p := &PaymentTerms{ID: "wrong-direct-home", Source: "TS0", Destination: "TS0", Sender: "alice", Recipient: "bob", Value: "20", Nonce: 0}
	h.reject("TS0", h.command(OpTransfer, p, "alice"))
}

func TestFundingAndRegistrationNeedBrokerSignaturesAndExactBackedProof(t *testing.T) {
	h := fixture(t)
	f := h.command(OpFund, nil, "mallory")
	f.BrokerID = "broker"
	f.Liquid = "200"
	h.reject("TS0", f)
	f = h.command(OpFund, nil, "broker")
	f.BrokerID = "broker"
	f.Liquid = "200"
	f.Value = "101"
	h.reject("TS0", f)
	f = h.command(OpFund, nil, "broker")
	f.BrokerID = "broker"
	f.Liquid = "200"
	_, fc := h.apply("TS0", f)
	r := h.command(OpRegister, nil, "mallory", fc)
	r.BrokerID = "broker"
	h.reject("MS0", r)
	x := fc.Entry.Event
	x.Value = "101"
	bad := h.certificate("TS0", f, x)
	r = h.command(OpRegister, nil, "broker", bad)
	r.BrokerID = "broker"
	h.reject("MS0", r)
	r = h.command(OpRegister, nil, "broker", fc)
	r.BrokerID = "broker"
	h.apply("MS0", r)
	r = h.command(OpRegister, nil, "broker", fc)
	r.BrokerID = "broker"
	h.reject("MS0", r)
	h.total("1400")
}

func TestRecipientPayoutAndTimeoutSerializeToOneTerminalOutcome(t *testing.T) {
	for _, first := range []string{"paid", "closed"} {
		t.Run(first, func(t *testing.T) {
			h := fixture(t)
			h.register()
			p := terms(first, "20", 0)
			_, source := h.start(p)
			if first == "paid" {
				_, paid := h.attempt(p, "bob", "20")
				h.tick("TS1", 8)
				h.reject("TS1", h.command(OpClose, p, ""))
				h.apply("MS0", h.command(OpFinish, p, "", paid))
				h.reject("MS0", h.command(OpCompensate, p, "", source))
			} else {
				h.tick("TS1", 8)
				_, closed := h.apply("TS1", h.command(OpClose, p, ""))
				late := h.command(OpAttempt, p, "broker")
				late.Attempt = &Attempt{Recipient: "bob", Value: "20"}
				h.reject("TS1", late)
				_, auth := h.apply("MS0", h.command(OpCompensate, p, "", closed, source))
				h.reject("MS0", h.command(OpFinish, p, ""))
				_, receipt := h.apply("TS1", h.command(OpDeliver, p, "", auth))
				h.apply("MS0", h.command(OpAck, p, "", receipt))
			}
			if h.states["TS1"].Accounts["bob"] != "20" {
				t.Fatal("recipient received wrong terminal amount")
			}
			h.total("1400")
		})
	}
}

func TestRepeatedFailuresExcludeReputation59AndExhaustedCollateral(t *testing.T) {
	h := fixture(t)
	h.cfg.InitialReputation = 99
	h.register()
	for i := 0; i < 8; i++ {
		p := terms(fmt.Sprintf("fault-%d", i), "1", uint64(i))
		_, source := h.start(p)
		_, closed := h.attempt(p, "bob", "2")
		_, auth := h.apply("MS0", h.command(OpCompensate, p, "", closed, source))
		_, receipt := h.apply("TS1", h.command(OpDeliver, p, "", auth))
		h.apply("MS0", h.command(OpAck, p, "", receipt))
		h.total("1400")
	}
	b := h.states["MS0"].Brokers["broker"]
	if b.Reputation != 59 || b.Deposit != "91" {
		t.Fatalf("failure history: %+v", b)
	}
	h.reject("MS0", h.command(OpReserve, terms("blocked-at-59", "1", 8), "alice"))
	if _, err := SelectBroker(h.states["MS0"], h.cfg, "1"); err == nil {
		t.Fatal("selected reputation59 broker")
	}
	denied := terms("unavailable-at-59", "1", 8)
	denied.Broker = ""
	_, denial := h.apply("MS0", h.command(OpUnavailable, denied, "alice"))
	if denial.Entry.Event.Type != "unavailable" || h.states["MS0"].Brokers["broker"] != b {
		t.Fatal("unavailability changed reputation or collateral")
	}
	h.total("1400")
	h = fixture(t)
	h.register()
	p := terms("consume-all", "100", 0)
	_, source := h.start(p)
	_, closed := h.attempt(p, "bob", "101")
	_, auth := h.apply("MS0", h.command(OpCompensate, p, "", closed, source))
	_, receipt := h.apply("TS1", h.command(OpDeliver, p, "", auth))
	h.apply("MS0", h.command(OpAck, p, "", receipt))
	h.reject("MS0", h.command(OpReserve, terms("after-depletion", "1", 1), "alice"))
	denied = terms("unavailable-after-depletion", "1", 1)
	denied.Broker = ""
	h.apply("MS0", h.command(OpUnavailable, denied, "alice"))
	h.total("1400")
}

func TestRewardOverflowRejectionLeavesHoldAndPaymentUnchanged(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("overflow", "20", 0)
	h.start(p)
	_, paid := h.attempt(p, "bob", "20")
	h.cfg.Reward = int64(^uint64(0) >> 1)
	h.reject("MS0", h.command(OpFinish, p, "", paid))
	b := h.states["MS0"].Brokers["broker"]
	if b.Reputation != 100 || b.Held != "20" || h.states["MS0"].Payments[p.ID].Status != "reserved" {
		t.Fatal("failed reward mutated settlement")
	}
	h.total("1400")
}

func TestNegativeNoncanonicalAndNonceOverflowPaymentsAreAtomic(t *testing.T) {
	for _, value := range []string{"0", "-1", "01", "1.0", "1e3", " 1"} {
		t.Run(value, func(t *testing.T) {
			h := fixture(t)
			h.register()
			h.reject("MS0", h.command(OpReserve, terms("bad-value", value, 0), "alice"))
			h.total("1400")
		})
	}
	h := fixture(t)
	h.register()
	h.states["TS0"].Nonces["alice"] = ^uint64(0)
	p := terms("nonce-overflow", "20", ^uint64(0))
	h.reject("MS0", h.command(OpReserve, p, "alice"))
	direct := &PaymentTerms{ID: "direct-overflow", Source: "TS0", Destination: "TS0", Sender: "alice", Recipient: "mallory", Value: "20", Nonce: ^uint64(0)}
	h.reject("TS0", h.command(OpTransfer, direct, "alice"))
	h.total("1400")
}

func TestUnavailableIntentIsCertifiedWithoutSpendingOrAuthorizingSource(t *testing.T) {
	h := fixture(t)
	h.register()
	p := terms("no-capacity", "101", 0)
	p.Broker = ""
	before := h.states["MS0"]
	cmd, denied := h.apply("MS0", h.command(OpUnavailable, p, "alice"))
	state := h.states["MS0"]
	if denied.Entry.Event.Type != "unavailable" || state.Payments[p.ID].Status != "unavailable" {
		t.Fatal("missing certified unavailability record")
	}
	if Hash(state.Accounts) != Hash(before.Accounts) || Hash(state.Nonces) != Hash(before.Nonces) || Hash(state.NonceClaims) != Hash(before.NonceClaims) || Hash(state.Brokers) != Hash(before.Brokers) {
		t.Fatal("denial changed funds, reputation, holds or nonce authorization")
	}
	old := state.Root()
	next, event, err := state.Apply(h.cfg, cmd)
	if err != nil || next.Root() != old || event.Type != "unavailable" {
		t.Fatal("identical denial replay changed state", err)
	}
	// New unadmitted intents may reuse the current source nonce: they grant no
	// source spending authority and consume no permanent manager claim.
	q := terms("second-denial", "102", 0)
	q.Broker = ""
	h.apply("MS0", h.command(OpUnavailable, q, "alice"))
	authorized := *p
	authorized.Broker = "broker"
	h.reject("TS0", h.command(OpSourcePay, &authorized, "alice", denied))
	if h.states["TS0"].Nonces["alice"] != 0 || len(h.states["MS0"].NonceClaims) != 0 {
		t.Fatal("denial consumed source nonce or granted collateral reservation")
	}
	h.total("1400")
}

func TestUnavailableRequiresNoEligibleBrokerSignatureAndValidHomeRoute(t *testing.T) {
	for _, scenario := range []string{"eligible", "signature", "sender-home", "recipient-home", "broker-chosen", "registered-broker-endpoint", "wrong-domain", "bad-value", "bad-route"} {
		t.Run(scenario, func(t *testing.T) {
			h := fixture(t)
			h.register()
			p := terms("denied-"+scenario, "101", 0)
			p.Broker = ""
			actor, domain := "alice", "MS0"
			switch scenario {
			case "eligible":
				p.Value = "100"
			case "signature":
				actor = "alice"
			case "sender-home":
				p.Sender = "bob"
				actor = "bob"
			case "recipient-home":
				p.Recipient = "alice"
			case "broker-chosen":
				p.Broker = "broker"
			case "registered-broker-endpoint":
				p.Recipient = "broker"
			case "wrong-domain":
				domain = "TS0"
			case "bad-value":
				p.Value = "0"
			case "bad-route":
				p.Destination = p.Source
			}
			command := h.command(OpUnavailable, p, actor)
			if scenario == "signature" {
				SignCommand(&command, h.keys["mallory"])
			}
			h.reject(domain, command)
			h.total("1400")
		})
	}
}

func (h *harness) preparedCertificate(final Certificate) Certificate {
	prepared := Certificate{Phase: "prepare", Entry: final.Entry, Block: final.Block}
	for _, member := range h.cfg.Committees[final.Entry.Domain].Members[:3] {
		prepared.Signatures = append(prepared.Signatures, SignPrepareEntry(final.Entry, member.ID, h.members[final.Entry.Domain][member.ID]))
	}
	return prepared
}

func TestPreparedVotesDoNotAuthorizeFundingOrSource(t *testing.T) {
	h := fixture(t)
	fund := h.command(OpFund, nil, "broker")
	fund.BrokerID = "broker"
	fund.Liquid = "200"
	_, funded := h.apply("TS0", fund)
	preparedFunding := h.preparedCertificate(funded)
	if err := VerifyPrepareCertificate(h.cfg, preparedFunding); err != nil {
		t.Fatalf("valid preparation quorum rejected: %v", err)
	}
	register := h.command(OpRegister, nil, "broker", preparedFunding)
	register.BrokerID = "broker"
	h.reject("MS0", register)
	// Merely changing the phase label cannot turn prepare-domain signatures
	// into durable final receipts, even though the Entry is byte-identical.
	launderedFunding := preparedFunding
	launderedFunding.Phase = "final"
	register = h.command(OpRegister, nil, "broker", launderedFunding)
	register.BrokerID = "broker"
	h.reject("MS0", register)
	register = h.command(OpRegister, nil, "broker", funded)
	register.BrokerID = "broker"
	h.apply("MS0", register)
	h.total("1400")

	p := terms("prepare-is-not-final", "20", 0)
	_, reserved := h.apply("MS0", h.command(OpReserve, p, "alice"))
	preparedReservation := h.preparedCertificate(reserved)
	h.reject("TS0", h.command(OpSourcePay, p, "alice", preparedReservation))
	launderedReservation := preparedReservation
	launderedReservation.Phase = "final"
	h.reject("TS0", h.command(OpSourcePay, p, "alice", launderedReservation))
	_, source := h.apply("TS0", h.command(OpSourcePay, p, "alice", reserved))
	h.total("1400")

	preparedSource := h.preparedCertificate(source)
	h.reject("TS1", h.command(OpArm, p, "", preparedSource))
	launderedSource := preparedSource
	launderedSource.Phase = "final"
	h.reject("TS1", h.command(OpArm, p, "", launderedSource))
	h.apply("TS1", h.command(OpArm, p, "", source))
	_, paid := h.attempt(p, "bob", "20")
	preparedPayout := h.preparedCertificate(paid)
	h.reject("MS0", h.command(OpFinish, p, "", preparedPayout))
	launderedPayout := preparedPayout
	launderedPayout.Phase = "final"
	h.reject("MS0", h.command(OpFinish, p, "", launderedPayout))
	h.apply("MS0", h.command(OpFinish, p, "", paid))
	h.total("1400")
}

func TestManagerReservationEnforcesReputationOrderAndStableID(t *testing.T) {
	h := fixture(t)
	for _, id := range []string{"broker-a", "broker-z"} {
		key := keyFor(id)
		h.keys[id] = key
		h.cfg.AccountKeys[id] = hex.EncodeToString(key.Public().(ed25519.PublicKey))
		for _, domain := range []string{"TS0", "TS1"} {
			h.cfg.Genesis[domain][id] = "200"
		}
	}
	for domain := range h.states {
		h.states[domain] = NewState(h.cfg, domain)
	}
	for _, id := range []string{"broker-a", "broker-z"} {
		fund := h.command(OpFund, nil, id)
		fund.BrokerID = id
		fund.Liquid = "200"
		_, funded := h.apply("TS0", fund)
		register := h.command(OpRegister, nil, id, funded)
		register.BrokerID = id
		h.apply("MS0", register)
	}
	h.total("2200")
	// Both brokers have the same funded capacity and reputation. The sender
	// cannot override the manager's stable-ID tie break in a signed request.
	p := terms("wrong-tie-break", "20", 0)
	p.Broker = "broker-z"
	h.reject("MS0", h.command(OpReserve, p, "alice"))
	if len(h.states["MS0"].NonceClaims) != 0 || h.states["MS0"].Brokers["broker-z"].Held != "0" {
		t.Fatal("rejected tie break consumed claim or collateral")
	}
	// A genuine completed payment gives broker-a a strictly higher reputation.
	p = terms("reward-selected-broker", "20", 0)
	p.Broker = "broker-a"
	h.start(p)
	attempt := h.command(OpAttempt, p, "broker-a")
	attempt.Attempt = &Attempt{Recipient: "bob", Value: "20"}
	_, paid := h.apply("TS1", attempt)
	h.apply("MS0", h.command(OpFinish, p, "", paid))
	if h.states["MS0"].Brokers["broker-a"].Reputation != 101 {
		t.Fatal("successful broker was not rewarded")
	}
	p = terms("wrong-reputation-order", "20", 1)
	p.Broker = "broker-z"
	h.reject("MS0", h.command(OpReserve, p, "alice"))
	h.total("2200")
	// Already-reserved collateral removes the highest-reputation broker from
	// this value's eligible set; the next ranked broker must now be accepted.
	hold := terms("occupy-best-broker", "90", 1)
	hold.Broker = "broker-a"
	h.apply("MS0", h.command(OpReserve, hold, "alice"))
	p = terms("capacity-fallback", "20", 2)
	p.Broker = "broker-z"
	_, reserved := h.apply("MS0", h.command(OpReserve, p, "alice"))
	if reserved.Entry.Event.Type != "reserved" || h.states["MS0"].Brokers["broker-a"].Held != "90" || h.states["MS0"].Brokers["broker-z"].Held != "20" {
		t.Fatal("manager did not use funded capacity fallback")
	}
	h.total("2200")
}

func TestSourceSubtransactionRequiresSenderAndSelectedBrokerAuthorization(t *testing.T) {
	for _, mode := range []string{"missing_broker", "wrong_broker_key", "missing_sender", "sender_signature_replaced"} {
		t.Run(mode, func(t *testing.T) {
			h := fixture(t)
			h.register()
			p := terms("dual-authorized", "20", 0)
			_, reservation := h.apply("MS0", h.command(OpReserve, p, "alice"))
			c := h.command(OpSourcePay, p, "alice", reservation)
			if mode != "missing_sender" {
				SignCommand(&c, h.keys["alice"])
			}
			if mode != "missing_broker" {
				key := h.keys["broker"]
				if mode == "wrong_broker_key" {
					key = h.keys["mallory"]
				}
				SignBrokerCommand(&c, key)
			}
			if mode == "sender_signature_replaced" {
				SignCommand(&c, h.keys["mallory"])
				if err := VerifyBrokerActor(h.cfg, c, p.Broker); err == nil {
					t.Fatal("broker signature did not bind the original sender authorization")
				}
			}
			h.rejectExact("TS0", c)
			if h.states["TS0"].Nonces["alice"] != 0 || h.states["TS0"].Accounts["alice"] != "1000" {
				t.Fatal("invalid first-leg authorization spent sender funds or nonce")
			}
			h.total("1400")
		})
	}
	// The valid first leg carries both signatures. Adding the broker signature
	// after the sender signs must preserve that sender authorization.
	h := fixture(t)
	h.register()
	p := terms("valid-dual-authorization", "20", 0)
	_, reservation := h.apply("MS0", h.command(OpReserve, p, "alice"))
	c, _ := h.apply("TS0", h.command(OpSourcePay, p, "alice", reservation))
	if c.Signature == "" || c.BrokerSignature == "" || VerifyActor(h.cfg, c, p.Sender) != nil || VerifyBrokerActor(h.cfg, c, p.Broker) != nil {
		t.Fatal("valid sender and broker authorizations do not verify together")
	}
	h.total("1400")
}

func TestSourceConfirmationBindsTimeAndWaitingDuration(t *testing.T) {
	h := fixture(t)
	h.register()
	h.tick("TS0", 5)
	h.tick("TS1", 17)
	p := terms("source-bound-wait", "20", 0)
	_, reservation := h.apply("MS0", h.command(OpReserve, p, "alice"))
	_, source := h.apply("TS0", h.command(OpSourcePay, p, "alice", reservation))
	if source.Entry.Event.Timestamp != 5 || source.Entry.Event.TimeoutTicks != 8 {
		t.Fatalf("source confirmation lacks immutable time/duration: %+v", source.Entry.Event)
	}
	for _, field := range []string{"timestamp", "duration"} {
		bad := source
		if field == "timestamp" {
			bad.Entry.Event.Timestamp++
		} else {
			bad.Entry.Event.TimeoutTicks++
		}
		h.reject("TS1", h.command(OpArm, p, "", bad))
	}
	// A destination cannot replace the agreed source duration with its own
	// default; independent shard clocks do not define an absolute source deadline.
	h.cfg.TimeoutTicks = 99
	_, armed := h.apply("TS1", h.command(OpArm, p, "", source))
	r := h.states["TS1"].Payments[p.ID]
	if r.Deadline != 25 || r.TimeoutTicks != 8 || r.ArmedAt != 17 || armed.Entry.Event.Timestamp != 17 || armed.Entry.Event.TimeoutTicks != 8 {
		t.Fatalf("destination changed source-bound waiting interval: %+v", r)
	}
	h.tick("TS1", 24)
	h.reject("TS1", h.command(OpClose, p, ""))
	h.tick("TS1", 25)
	_, closed := h.apply("TS1", h.command(OpClose, p, ""))
	if closed.Entry.Event.Timestamp != 25 || closed.Entry.Event.Deadline != 25 || closed.Entry.Event.TimeoutTicks != 8 {
		t.Fatal("timeout proof did not bind the source waiting duration and destination deadline")
	}
	// Even a structurally well-formed, signed closure cannot replace the
	// duration the source certified for this particular payment.
	wrongDuration := closed.Entry.Event
	wrongDuration.TimeoutTicks = 9
	badClosure := h.certificate("TS1", closed.Block.Transaction.Command, wrongDuration)
	h.reject("MS0", h.command(OpCompensate, p, "", badClosure, source))
	_, authorized := h.apply("MS0", h.command(OpCompensate, p, "", closed, source))
	if authorized.Entry.Event.TimeoutTicks != 8 || authorized.Entry.Event.Deadline != 25 {
		t.Fatal("compensation dropped its certified interval")
	}
	_, receipt := h.apply("TS1", h.command(OpDeliver, p, "", authorized))
	h.apply("MS0", h.command(OpAck, p, "", receipt))
	h.total("1400")
}

func TestDestinationWaitingIntervalAndTerminalProofTiming(t *testing.T) {
	for _, mode := range []string{"changed_deadline", "changed_duration", "changed_arm_time"} {
		t.Run(mode, func(t *testing.T) {
			h := fixture(t)
			h.register()
			p := terms("fixed-destination-interval", "20", 0)
			h.start(p)
			r := h.states["TS1"].Payments[p.ID]
			switch mode {
			case "changed_deadline":
				r.Deadline++
			case "changed_duration":
				r.TimeoutTicks++
			case "changed_arm_time":
				r.ArmedAt++
			}
			h.states["TS1"].Payments[p.ID] = r
			attempt := h.command(OpAttempt, p, "broker")
			attempt.Attempt = &Attempt{Recipient: "bob", Value: "20"}
			h.reject("TS1", attempt)
		})
	}
	for _, event := range []Event{
		{Type: "paid", Timestamp: 20, Deadline: 20, TimeoutTicks: 8},
		{Type: "paid", Timestamp: 11, Deadline: 20, TimeoutTicks: 8},
		{Type: "closed", Reason: "timeout", Timestamp: 19, Deadline: 20, TimeoutTicks: 8},
		{Type: "closed", Reason: "wrong_value", Timestamp: 20, Deadline: 20, TimeoutTicks: 8},
		{Type: "closed", Reason: "wrong_receiver", Timestamp: 15, Deadline: 20},
	} {
		if err := terminalTiming(event); err == nil {
			t.Fatalf("invalid certified terminal timing accepted: %+v", event)
		}
	}
	for _, event := range []Event{
		{Type: "paid", Timestamp: 19, Deadline: 20, TimeoutTicks: 8},
		{Type: "closed", Reason: "timeout", Timestamp: 20, Deadline: 20, TimeoutTicks: 8},
		{Type: "closed", Reason: "wrong_value", Timestamp: 12, Deadline: 20, TimeoutTicks: 8},
	} {
		if err := terminalTiming(event); err != nil {
			t.Fatalf("valid certified terminal timing rejected: %+v: %v", event, err)
		}
	}
}
