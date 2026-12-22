package main

import (
	"blockEmulator/rfchain"
	"context"
	"flag"
	"fmt"
	"time"
)

// A signed clock transition probes the real consensus network without giving
// the driver replica keys or changing token balances.
func runPBFTProbe(args []string) error {
	flags := flag.NewFlagSet("pbft-probe", flag.ContinueOnError)
	run := flags.String("run", "", "experiment directory")
	domain := flags.String("domain", "MS0", "committee")
	tick := flags.Uint64("tick", 1, "logical clock value")
	id := flags.String("id", "consensus-probe", "unique command ID")
	output := flags.String("output", "", "certificate JSON path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	cfg, keys, _, err := loadRun(*run)
	if err != nil {
		return err
	}
	key, err := decodeKey(keys.Actors[cfg.ClockAccount])
	if err != nil {
		return err
	}
	_ = tick
	command := rfchain.Command{Type: rfchain.OpTick, ID: *id, Actor: cfg.ClockAccount}
	rfchain.SignCommand(&command, key)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cert, err := rfchain.NewClient(cfg).Commit(ctx, *domain, command)
	if err != nil {
		return err
	}
	if *output != "" {
		if err = writeJSON(*output, cert); err != nil {
			return err
		}
	}
	fmt.Printf("PBFT probe passed: %s height=%d view=%d final_signers=%d\n", *domain, cert.Entry.Height, cert.PBFT.Prepared.PrePrepare.Vote.View, len(cert.Signatures))
	return nil
}
