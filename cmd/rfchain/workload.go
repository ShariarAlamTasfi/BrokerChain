package main

import (
	"blockEmulator/rfchain"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"time"
)

type workloadInput struct {
	Row         int    `json:"row"`
	Sender      string `json:"sender"`
	Recipient   string `json:"recipient"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Value       string `json:"value"`
}

func addressShard(address string) (string, error) {
	if len(address) != 40 {
		return "", errors.New("address must have 40 hexadecimal digits")
	}
	if _, err := hex.DecodeString(address); err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(address[len(address)-8:], 16, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("TS%d", n%2), nil
}

// readWorkload accepts the positive-value ordinary-transfer prefix. Source and
// destination use the same last-eight-hex-digits mapping as BlockEmulator.
func readWorkload(path string, count int) ([]workloadInput, string, error) {
	if count <= 0 {
		return nil, "", errors.New("count must be positive")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	h := sha256.New()
	reader := csv.NewReader(io.TeeReader(f, h))
	reader.FieldsPerRecord = -1
	inputs := []workloadInput{}
	row := 0
	for len(inputs) < count {
		cells, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", err
		}
		row++
		if len(cells) < 9 {
			return nil, "", fmt.Errorf("CSV row %d has fewer than 9 columns", row)
		}
		if cells[6] != "0" || cells[7] != "0" || len(cells[3]) <= 16 || len(cells[4]) <= 16 || cells[3] == cells[4] {
			continue
		}
		if !strings.HasPrefix(cells[3], "0x") || !strings.HasPrefix(cells[4], "0x") {
			return nil, "", fmt.Errorf("CSV row %d invalid address prefix", row)
		}
		value, ok := new(big.Int).SetString(cells[8], 10)
		if !ok || value.Sign() < 0 || value.String() != cells[8] {
			return nil, "", fmt.Errorf("CSV row %d invalid amount", row)
		}
		if value.Sign() == 0 {
			continue
		}
		sender, recipient := strings.ToLower(cells[3][2:]), strings.ToLower(cells[4][2:])
		if sender == recipient {
			continue
		}
		source, err := addressShard(sender)
		if err != nil {
			return nil, "", fmt.Errorf("row %d sender: %w", row, err)
		}
		destination, err := addressShard(recipient)
		if err != nil {
			return nil, "", fmt.Errorf("row %d recipient: %w", row, err)
		}
		inputs = append(inputs, workloadInput{Row: row, Sender: sender, Recipient: recipient, Source: source, Destination: destination, Value: value.String()})
	}
	if len(inputs) != count {
		return nil, "", fmt.Errorf("requested %d accepted inputs but found %d", count, len(inputs))
	}
	if _, err = io.Copy(h, f); err != nil {
		return nil, "", err
	} // bufio in csv may read ahead; hash covers all bytes passed to TeeReader plus remaining file.
	return inputs, hex.EncodeToString(h.Sum(nil)), nil
}

func (e *experiment) payment(ctx context.Context, p rfchain.PaymentTerms, mode string, exercise bool) error {
	before, err := e.snapshots(ctx)
	if err != nil {
		return err
	}
	p.Nonce = before[p.Source].Nonces[p.Sender]
	broker, err := rfchain.SelectBroker(before[e.cfg.Manager], e.cfg, p.Value)
	if err != nil {
		if !errors.Is(err, rfchain.ErrNoEligibleBroker) {
			return err
		}
		return e.unavailable(ctx, p, before)
	}
	p.Broker = broker
	oldBroker := before[e.cfg.Manager].Brokers[broker]
	result := caseResult{ID: p.ID, Mode: mode, Broker: broker, Value: p.Value, Terms: p, Checks: map[string]bool{}}
	reserve := e.command(rfchain.OpReserve, &p, p.Sender)
	_, reserved, err := e.commit(ctx, e.cfg.Manager, reserve)
	if err != nil {
		return err
	}
	if _, err = e.snapshots(ctx); err != nil {
		return err
	}
	if mode == "cancelled" {
		sourceCancel := e.command(rfchain.OpSourceCancel, &p, p.Sender, reserved)
		_, cancelled, err := e.commit(ctx, p.Source, sourceCancel)
		if err != nil {
			return err
		}
		_, settled, err := e.commit(ctx, e.cfg.Manager, e.command(rfchain.OpCancel, &p, "", cancelled))
		if err != nil {
			return err
		}
		if err = e.reject(ctx, p.Source, e.command(rfchain.OpSourcePay, &p, p.Sender, reserved)); err != nil {
			return err
		}
		after, err := e.snapshots(ctx)
		if err != nil {
			return err
		}
		result.Checks["no_source_debit"] = after[p.Source].Accounts[p.Sender] == before[p.Source].Accounts[p.Sender] && after[p.Source].Accounts[p.Broker] == before[p.Source].Accounts[p.Broker]
		result.Checks["hold_released"] = after[e.cfg.Manager].Brokers[broker] == oldBroker
		result.Checks["no_recipient_credit"] = after[p.Destination].Accounts[p.Recipient] == before[p.Destination].Accounts[p.Recipient]
		result.Checks["nonce_consumed"] = after[p.Source].Nonces[p.Sender] == p.Nonce+1
		result.SourceCertificate = &cancelled
		result.ManagerCertificate = &settled
		result.Terminal = "cancelled"
		e.report.Cancelled++
	} else {
		sourceCmd := e.command(rfchain.OpSourcePay, &p, p.Sender, reserved)
		sourceCmd, source, err := e.commit(ctx, p.Source, sourceCmd)
		if err != nil {
			return err
		}
		_, armed, err := e.commit(ctx, p.Destination, e.command(rfchain.OpArm, &p, "", source))
		if err != nil {
			return err
		}
		if exercise { // An under-quorum source claim cannot create another destination payment.
			forged := source
			forged.Signatures = append([]rfchain.Attestation{}, source.Signatures[:2]...)
			if err = e.reject(ctx, p.Destination, e.command(rfchain.OpArm, &p, "", forged)); err != nil {
				return err
			}
		}
		var terminal rfchain.Certificate
		var ordinaryCmd rfchain.Command
		if mode == "withhold" {
			if exercise {
				if err = e.reject(ctx, p.Destination, e.command(rfchain.OpClose, &p, "")); err != nil {
					return err
				}
			}
			wait := time.Until(time.UnixMilli(int64(armed.Entry.Event.Deadline)))
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
			_, terminal, err = e.commit(ctx, p.Destination, e.command(rfchain.OpClose, &p, ""))
			if err != nil {
				return err
			}
		} else {
			attempt := e.command(rfchain.OpAttempt, &p, p.Broker, source)
			attempt.Attempt = &rfchain.Attempt{Recipient: p.Recipient, Value: p.Value}
			if mode == "wrong_value" {
				attempt.Attempt.Value = delta(p.Value, "1", false)
			} else if mode == "wrong_receiver" {
				attempt.Attempt.Recipient = "carol"
				if p.Recipient == "carol" {
					attempt.Attempt.Recipient = "bob"
				}
			} else if mode != "honest" {
				return fmt.Errorf("unknown payment mode %s", mode)
			}
			ordinaryCmd, terminal, err = e.commit(ctx, p.Destination, attempt)
			if err != nil {
				return err
			}
		}
		var managerCert rfchain.Certificate
		var terminalCmd rfchain.Command
		var deliveryCmd rfchain.Command
		var ackCmd rfchain.Command
		if terminal.Entry.Event.Type == "paid" {
			terminalCmd, managerCert, err = e.commit(ctx, e.cfg.Manager, e.command(rfchain.OpFinish, &p, "", terminal))
			if err != nil {
				return err
			}
			result.Terminal = "normal"
			e.report.Ordinary++
			result.Checks["ordinary_receipt"] = mode == "honest"
		} else {
			wantReason := map[string]string{"wrong_value": "wrong_value", "wrong_receiver": "wrong_receiver", "withhold": "timeout"}[mode]
			if terminal.Entry.Event.Type != "closed" || terminal.Entry.Event.Reason != wantReason {
				return fmt.Errorf("unexpected terminal failure %s/%s for %s", terminal.Entry.Event.Type, terminal.Entry.Event.Reason, mode)
			}
			closedState, err := e.snapshots(ctx)
			if err != nil {
				return err
			}
			result.Checks["malformed_leg_moves_no_money"] = closedState[p.Destination].Accounts[p.Recipient] == before[p.Destination].Accounts[p.Recipient] && closedState[p.Destination].Accounts[p.Broker] == before[p.Destination].Accounts[p.Broker] && closedState[p.Destination].Accounts["carol"] == before[p.Destination].Accounts["carol"]
			terminalCmd, managerCert, err = e.commit(ctx, e.cfg.Manager, e.command(rfchain.OpCompensate, &p, "", terminal, source))
			if err != nil {
				return err
			}
			if _, err = e.snapshots(ctx); err != nil {
				return err
			}
			var delivered rfchain.Certificate
			deliveryCmd, delivered, err = e.commit(ctx, p.Destination, e.command(rfchain.OpDeliver, &p, "", managerCert))
			if err != nil {
				return err
			}
			if _, err = e.snapshots(ctx); err != nil {
				return err
			}
			var acknowledged rfchain.Certificate
			ackCmd, acknowledged, err = e.commit(ctx, e.cfg.Manager, e.command(rfchain.OpAck, &p, "", delivered))
			if err != nil {
				return err
			}
			result.Terminal = "compensated"
			result.CompensationCertificate = &delivered
			result.AckCertificate = &acknowledged
			e.report.Compensated++
			late := e.command(rfchain.OpAttempt, &p, p.Broker, source)
			late.Attempt = &rfchain.Attempt{Recipient: p.Recipient, Value: p.Value}
			if err = e.reject(ctx, p.Destination, late); err != nil {
				return err
			}
		}
		if exercise {
			if err = e.replay(ctx, p.Source, sourceCmd); err != nil {
				return err
			}
			if ordinaryCmd.ID != "" {
				if err = e.replay(ctx, p.Destination, ordinaryCmd); err != nil {
					return err
				}
			}
			if err = e.replay(ctx, e.cfg.Manager, terminalCmd); err != nil {
				return err
			}
			if deliveryCmd.ID != "" {
				if err = e.replay(ctx, p.Destination, deliveryCmd); err != nil {
					return err
				}
				if err = e.replay(ctx, e.cfg.Manager, ackCmd); err != nil {
					return err
				}
			}
			if terminal.Entry.Event.Type == "paid" {
				if err = e.reject(ctx, p.Destination, e.command(rfchain.OpClose, &p, "")); err != nil {
					return err
				}
			}
		}
		after, err := e.snapshots(ctx)
		if err != nil {
			return err
		}
		currentBroker := after[e.cfg.Manager].Brokers[broker]
		result.Checks["source_finality_preserved"] = after[p.Source].Accounts[p.Sender] == delta(before[p.Source].Accounts[p.Sender], p.Value, false) && after[p.Source].Accounts[broker] == delta(before[p.Source].Accounts[broker], p.Value, true) && after[p.Source].Payments[p.ID].Status == "source_paid"
		result.Checks["receiver_exactly_once"] = after[p.Destination].Accounts[p.Recipient] == delta(before[p.Destination].Accounts[p.Recipient], p.Value, true)
		result.Checks["collateral_hold_released"] = currentBroker.Held == oldBroker.Held
		result.Checks["nonce_consumed"] = after[p.Source].Nonces[p.Sender] == p.Nonce+1
		if result.Terminal == "normal" {
			result.Checks["escrow_unchanged"] = currentBroker.Deposit == oldBroker.Deposit
			result.Checks["reputation_reward_once"] = currentBroker.Reputation == oldBroker.Reputation+e.cfg.Reward
			result.Checks["destination_broker_funded_payment"] = after[p.Destination].Accounts[broker] == delta(before[p.Destination].Accounts[broker], p.Value, false)
		} else {
			result.Checks["escrow_funded_compensation"] = currentBroker.Deposit == delta(oldBroker.Deposit, p.Value, false)
			expected := oldBroker.Reputation - e.cfg.Penalty
			if expected < 0 {
				expected = 0
			}
			result.Checks["reputation_penalty_once"] = currentBroker.Reputation == expected
			result.Checks["destination_broker_unchanged"] = after[p.Destination].Accounts[broker] == before[p.Destination].Accounts[broker]
			result.Checks["delivery_acknowledged"] = after[e.cfg.Manager].Outbox[p.ID].Acked
		}
		result.SourceCertificate = &source
		result.DestinationCertificate = &terminal
		result.ManagerCertificate = &managerCert
		e.report.Cross++
	}
	result.Checks["conservation_and_replica_agreement"] = true
	result.Passed = true
	for name, ok := range result.Checks {
		if !ok {
			result.Passed = false
			e.report.Cases = append(e.report.Cases, result)
			return fmt.Errorf("case %s failed %s", p.ID, name)
		}
	}
	e.report.Cases = append(e.report.Cases, result)
	return nil
}

// A certified admission refusal accounts for an input without reporting it as
// a completed payment. Selection failure never bypasses the reputation policy.
func (e *experiment) unavailable(ctx context.Context, p rfchain.PaymentTerms, before map[string]*rfchain.State) error {
	p.Broker = ""
	_, denied, err := e.commit(ctx, e.cfg.Manager, e.command(rfchain.OpUnavailable, &p, p.Sender))
	if err != nil {
		return err
	}
	after, err := e.snapshots(ctx)
	if err != nil {
		return err
	}
	result := caseResult{ID: p.ID, Mode: "unavailable", Value: p.Value, Terms: p, Terminal: "unavailable", ManagerCertificate: &denied, Checks: map[string]bool{
		"certified_admission_refused":           denied.Entry.Event.Type == "unavailable" && after[e.cfg.Manager].Payments[p.ID].Status == "unavailable",
		"source_state_unchanged":                before[p.Source].Root() == after[p.Source].Root(),
		"destination_state_unchanged":           before[p.Destination].Root() == after[p.Destination].Root(),
		"accounts_unchanged":                    rfchain.Hash(before[e.cfg.Manager].Accounts) == rfchain.Hash(after[e.cfg.Manager].Accounts),
		"escrow_holds_and_reputation_unchanged": rfchain.Hash(before[e.cfg.Manager].Brokers) == rfchain.Hash(after[e.cfg.Manager].Brokers),
		"nonce_unchanged":                       rfchain.Hash(before[e.cfg.Manager].Nonces) == rfchain.Hash(after[e.cfg.Manager].Nonces) && before[p.Source].Nonces[p.Sender] == after[p.Source].Nonces[p.Sender],
		"compensation_outbox_unchanged":         rfchain.Hash(before[e.cfg.Manager].Outbox) == rfchain.Hash(after[e.cfg.Manager].Outbox),
		"conservation_and_replica_agreement":    true,
	}, Passed: true}
	for name, ok := range result.Checks {
		if !ok {
			result.Passed = false
			e.report.Cases = append(e.report.Cases, result)
			return fmt.Errorf("case %s failed %s", p.ID, name)
		}
	}
	e.report.Cases = append(e.report.Cases, result)
	e.report.Unavailable++
	return nil
}

func demo(args []string) error {
	flags := flag.NewFlagSet("demo", flag.ContinueOnError)
	run := flags.String("run", "", "run directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	e, err := newExperiment(*run, "demo")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err = e.register(ctx)
	if err == nil {
		workloadStarted := time.Now()
		for i, mode := range []string{"honest", "wrong_value", "wrong_receiver", "withhold", "cancelled"} {
			caseStarted := time.Now()
			p := rfchain.PaymentTerms{ID: fmt.Sprintf("demo-parent-%d", i+1), Source: "TS0", Destination: "TS1", Sender: "alice", Recipient: "bob", Value: fmt.Sprint(10 + i)}
			if err = e.payment(ctx, p, mode, true); err != nil {
				break
			}
			e.report.Cases[len(e.report.Cases)-1].ElapsedSeconds = time.Since(caseStarted).Seconds()
			e.report.Inputs++
			fmt.Printf("Demo %s: checked\n", mode)
		}
		e.report.WorkloadSeconds = time.Since(workloadStarted).Seconds()
	}
	if err == nil {
		_, err = e.snapshots(ctx)
	}
	return e.finish(err)
}

func (e *experiment) direct(ctx context.Context, p rfchain.PaymentTerms) error {
	before, err := e.snapshots(ctx)
	if err != nil {
		return err
	}
	p.Nonce = before[p.Source].Nonces[p.Sender]
	_, cert, err := e.commit(ctx, p.Source, e.command(rfchain.OpTransfer, &p, p.Sender))
	if err != nil {
		return err
	}
	after, err := e.snapshots(ctx)
	if err != nil {
		return err
	}
	result := caseResult{ID: p.ID, Mode: "direct", Value: p.Value, Terms: p, Terminal: "direct", SourceCertificate: &cert, Checks: map[string]bool{"sender_exact_debit": after[p.Source].Accounts[p.Sender] == delta(before[p.Source].Accounts[p.Sender], p.Value, false), "recipient_exact_credit": after[p.Source].Accounts[p.Recipient] == delta(before[p.Source].Accounts[p.Recipient], p.Value, true), "nonce_consumed": after[p.Source].Nonces[p.Sender] == p.Nonce+1, "conservation_and_replica_agreement": true}, Passed: true}
	for name, ok := range result.Checks {
		if !ok {
			result.Passed = false
			e.report.Cases = append(e.report.Cases, result)
			return fmt.Errorf("case %s failed %s", p.ID, name)
		}
	}
	e.report.Cases = append(e.report.Cases, result)
	e.report.Direct++
	return nil
}
func replayWorkload(args []string) error {
	flags := flag.NewFlagSet("replay", flag.ContinueOnError)
	run := flags.String("run", "", "run directory")
	dataset := flags.String("dataset", "", "BlockEmulator CSV")
	count := flags.Int("count", 100, "accepted inputs")
	rate := flags.Int("fault-rate", 20, "percentage of cross-shard parents given a malicious broker attempt")
	seed := flags.Int64("seed", 1, "deterministic fault-selection seed")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *rate < 0 || *rate > 100 {
		return errors.New("fault-rate must be in [0,100]")
	}
	inputs, hash, err := readWorkload(*dataset, *count)
	if err != nil {
		return err
	}
	e, err := newExperiment(*run, "replay")
	if err != nil {
		return err
	}
	e.report.Dataset = *dataset
	e.report.DatasetHash = hash
	e.report.Seed = *seed
	e.report.FaultRate = *rate
	if e.manifest.DatasetHash != hash || e.manifest.AcceptedInputs < *count {
		return e.finish(errors.New("workload differs from initialized dataset or exceeds provisioned count"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(120+*count*10)*time.Second)
	defer cancel()
	err = e.register(ctx)
	rng := rand.New(rand.NewSource(*seed))
	if err == nil {
		workloadStarted := time.Now()
		for i, in := range inputs {
			caseStarted := time.Now()
			p := rfchain.PaymentTerms{ID: fmt.Sprintf("csv-parent-%06d", i+1), Sender: in.Sender, Recipient: in.Recipient, Source: in.Source, Destination: in.Destination, Value: in.Value}
			if p.Source == p.Destination {
				err = e.direct(ctx, p)
			} else {
				mode := "honest"
				if rng.Intn(100) < *rate {
					mode = []string{"wrong_value", "wrong_receiver", "withhold"}[rng.Intn(3)]
				}
				err = e.payment(ctx, p, mode, false)
			}
			if err != nil {
				break
			}
			e.report.Cases[len(e.report.Cases)-1].ElapsedSeconds = time.Since(caseStarted).Seconds()
			e.report.Inputs++
			if (i+1)%10 == 0 {
				fmt.Printf("Workload %d/%d original inputs accounted; completed=%d unavailable=%d\n", i+1, len(inputs), e.report.Direct+e.report.Cross, e.report.Unavailable)
			}
		}
		e.report.WorkloadSeconds = time.Since(workloadStarted).Seconds()
	}
	if err == nil {
		_, err = e.snapshots(ctx)
		e.report.Checks["all_original_inputs_accounted"] = e.report.Inputs == *count && e.report.Direct+e.report.Cross+e.report.Unavailable == *count
		e.report.Checks["all_source_committed_settled"] = e.report.Ordinary+e.report.Compensated == e.report.Cross
		if !e.report.Checks["all_original_inputs_accounted"] || !e.report.Checks["all_source_committed_settled"] {
			err = errors.New("input accounting or committed-payment settlement counts disagree")
		}
	}
	return e.finish(err)
}
