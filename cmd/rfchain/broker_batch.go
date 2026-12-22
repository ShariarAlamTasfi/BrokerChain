package main

import (
	"blockEmulator/rfchain"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
)

type brokerBatchRequest struct {
	Domain   string            `json:"domain"`
	Commands []rfchain.Command `json:"commands"`
}

type brokerBatchResponse struct {
	Commands []rfchain.Command `json:"commands,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// A broker authorizes each child with the same role, intent and finalized-proof
// checks as /act. Signing a batch does not transfer assets or manufacture votes.
func (broker *brokerService) registerBatchAuthorization(mux *http.ServeMux) {
	mux.HandleFunc("/authorize-batch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(err error) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(brokerBatchResponse{Error: err.Error()})
		}
		if r.Method != http.MethodPost {
			fail(errors.New("POST required"))
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))
		decoder.DisallowUnknownFields()
		var request brokerBatchRequest
		if err := decoder.Decode(&request); err != nil {
			fail(err)
			return
		}
		var trailing interface{}
		if err := decoder.Decode(&trailing); err != io.EOF {
			fail(errors.New("exactly one batch authorization request required"))
			return
		}
		if len(request.Commands) == 0 || len(request.Commands) > rfchain.MaxBatchTransactions {
			fail(errors.New("invalid authorization batch size"))
			return
		}
		signed := make([]rfchain.Command, len(request.Commands))
		seen := map[string]bool{}
		for index, command := range request.Commands {
			if command.Type == rfchain.OpBatch || seen[command.ID] {
				fail(errors.New("nested or duplicate broker action"))
				return
			}
			seen[command.ID] = true
			var err error
			signed[index], err = broker.authorize(brokerActionRequest{Domain: request.Domain, Command: command})
			if err != nil {
				fail(fmt.Errorf("action %d: %w", index, err))
				return
			}
		}
		_ = json.NewEncoder(w).Encode(brokerBatchResponse{Commands: signed})
	})
}

// authorizeBatch preserves positions while contacting independent broker key
// owners in parallel. Every returned signature is checked before submission.
func (e *experiment) authorizeBatch(ctx context.Context, domain string, commands []rfchain.Command) ([]rfchain.Command, error) {
	if len(commands) == 0 || len(commands) > rfchain.MaxBatchTransactions {
		return nil, errors.New("invalid command authorization batch size")
	}
	independent := make([]rfchain.Command, len(commands))
	groups := map[string][]int{}
	for index, command := range commands {
		independent[index] = command
		if err := e.sign(&independent[index]); err != nil {
			return nil, err
		}
		if broker := brokerFor(e.cfg, command); broker != "" {
			groups[broker] = append(groups[broker], index)
		}
	}
	type result struct {
		broker   string
		indices  []int
		commands []rfchain.Command
		err      error
	}
	results := make(chan result, len(groups))
	var workers sync.WaitGroup
	brokers := make([]string, 0, len(groups))
	for broker := range groups {
		brokers = append(brokers, broker)
	}
	sort.Strings(brokers)
	for _, broker := range brokers {
		indices := groups[broker]
		workers.Add(1)
		go func(broker string, indices []int) {
			defer workers.Done()
			request := brokerBatchRequest{Domain: domain}
			for _, index := range indices {
				request.Commands = append(request.Commands, independent[index])
			}
			payload, err := json.Marshal(request)
			var response brokerBatchResponse
			if err == nil {
				var req *http.Request
				req, err = http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.BrokerURLs[broker]+"/authorize-batch", bytes.NewReader(payload))
				if err == nil {
					req.Header.Set("Content-Type", "application/json")
					var reply *http.Response
					reply, err = e.client.HTTPClient.Do(req)
					if err == nil {
						err = json.NewDecoder(io.LimitReader(reply.Body, 32<<20)).Decode(&response)
						_ = reply.Body.Close()
						if err == nil && (reply.StatusCode != http.StatusOK || response.Error != "") {
							err = fmt.Errorf("broker %s: %s", broker, response.Error)
						}
					}
				}
			}
			results <- result{broker: broker, indices: indices, commands: response.Commands, err: err}
		}(broker, indices)
	}
	workers.Wait()
	close(results)
	for result := range results {
		if result.err != nil {
			return nil, result.err
		}
		if len(result.commands) != len(result.indices) {
			return nil, errors.New("broker returned a different batch size")
		}
		for localIndex, command := range result.commands {
			index := result.indices[localIndex]
			expected, received := independent[index], command
			expected.Signature, received.Signature = "", ""
			expected.BrokerSignature, received.BrokerSignature = "", ""
			if rfchain.CommandHash(expected) != rfchain.CommandHash(received) {
				return nil, errors.New("broker changed a batch action")
			}
			if command.Type == rfchain.OpSourcePay {
				if err := rfchain.VerifyActor(e.cfg, command, command.Payment.Sender); err != nil {
					return nil, err
				}
				if err := rfchain.VerifyBrokerActor(e.cfg, command, result.broker); err != nil {
					return nil, err
				}
			} else if err := rfchain.VerifyActor(e.cfg, command, result.broker); err != nil {
				return nil, err
			}
			independent[index] = command
		}
	}
	return independent, nil
}
