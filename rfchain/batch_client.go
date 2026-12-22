package rfchain

import (
	"context"
	"errors"
)

// CommitBatch submits one real PBFT proposal for a block of independently
// authenticated commands. Each returned receipt proves its own executed leaf.
func (c *Client) CommitBatch(ctx context.Context, domain string, commands []Command) ([]Certificate, error) {
	if len(commands) == 0 {
		return nil, errors.New("empty command batch")
	}
	for _, command := range commands {
		if command.Type == OpBatch || len(command.Batch) != 0 {
			return nil, errors.New("batch inputs must be individual commands")
		}
	}
	capacity := c.cfg.BatchCapacity
	if capacity == 0 {
		capacity = 1
	}
	if capacity < 1 || capacity > MaxBatchTransactions || len(commands) > capacity {
		return nil, errors.New("command batch exceeds configured capacity")
	}
	if len(commands) == 1 {
		certificate, err := c.Commit(ctx, domain, commands[0])
		if err != nil {
			return nil, err
		}
		return []Certificate{certificate}, nil
	}
	var independent []Command
	if err := copyWire(commands, &independent); err != nil {
		return nil, err
	}
	batch := Command{Type: OpBatch, ID: "batch-" + Hash(independent), Batch: independent}
	certificate, err := c.Commit(ctx, domain, batch)
	if err != nil {
		return nil, err
	}
	return NewBatchCertificates(c.cfg, certificate)
}
