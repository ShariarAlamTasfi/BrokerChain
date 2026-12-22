package main

import (
	"blockEmulator/rfchain"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBrokerBatchAuthorizationUsesOwnedKeyAndRejectsInvalidMember(t *testing.T) {
	_, cfg, key := brokerTestIdentity(t)
	broker, err := newBrokerService(cfg, "broker-a", key)
	if err != nil {
		t.Fatal(err)
	}
	valid := rfchain.Command{Type: rfchain.OpFund, ID: "batch-owned-fund", Actor: "broker-a", BrokerID: "broker-a", Liquid: "10"}
	post := func(value interface{}) (int, brokerBatchResponse) {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		broker.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/authorize-batch", bytes.NewReader(data)))
		var response brokerBatchResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return recorder.Code, response
	}
	status, response := post(brokerBatchRequest{Domain: "TS0", Commands: []rfchain.Command{valid}})
	if status != http.StatusOK || len(response.Commands) != 1 || rfchain.VerifyActor(cfg, response.Commands[0], "broker-a") != nil {
		t.Fatal("valid batch authorization failed", status, response.Error)
	}
	bad := valid
	bad.ID, bad.Actor, bad.BrokerID = "foreign-broker", "broker-b", "broker-b"
	for _, test := range []brokerBatchRequest{
		{Domain: "TS0", Commands: []rfchain.Command{valid, bad}},
		{Domain: "TS0", Commands: []rfchain.Command{valid, valid}},
		{Domain: "TS0", Commands: []rfchain.Command{{Type: rfchain.OpBatch, ID: "nested", Batch: []rfchain.Command{valid}}}},
		{Domain: "MS0", Commands: []rfchain.Command{valid}},
		{Domain: "TS0", Commands: nil},
	} {
		status, response := post(test)
		if status == http.StatusOK || response.Error == "" || len(response.Commands) != 0 {
			t.Fatal("invalid authorization batch returned signed actions", status)
		}
	}
	// Signing does not execute a funding command or access a member key. A GET
	// or trailing JSON body must not become an authorization request.
	recorder := httptest.NewRecorder()
	broker.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/authorize-batch", nil))
	if recorder.Code == http.StatusOK {
		t.Fatal("GET authorized a batch")
	}
	data, _ := json.Marshal(brokerBatchRequest{Domain: "TS0", Commands: []rfchain.Command{valid}})
	recorder = httptest.NewRecorder()
	broker.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/authorize-batch", bytes.NewReader(append(data, []byte(" {}")...))))
	if recorder.Code == http.StatusOK {
		t.Fatal("trailing JSON authorized a batch")
	}
}
