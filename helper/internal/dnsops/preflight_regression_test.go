package dnsops

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/libdns/libdns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/fakedns"
)

func TestInvalidAdditionsAreRejectedBeforeWritesAndInDryRuns(t *testing.T) {
	if os.Getenv("DNSHELPER_REGRESSION_170") != "1" {
		t.Skip("set DNSHELPER_REGRESSION_170=1 to run pending validation regressions")
	}
	ctx := context.Background()
	old := rec("www", "A", "192.0.2.1")
	invalid := rec("www", "A", "not-an-ip")
	cases := []struct {
		name string
		run  func(*Ops, bool) error
	}{
		{"append", func(o *Ops, dry bool) error {
			_, err := o.AppendRecords(ctx, []contract.Record{invalid}, dry)
			return err
		}},
		{"set", func(o *Ops, dry bool) error {
			_, err := o.SetRecords(ctx, []contract.Record{invalid}, contract.ModeRRset, nil, dry)
			return err
		}},
		{"apply", func(o *Ops, dry bool) error {
			_, err := o.ApplyChanges(ctx, []contract.Record{old}, []contract.Record{invalid}, dry)
			return err
		}},
	}
	for _, tt := range cases {
		for _, dry := range []bool{false, true} {
			name := tt.name
			if dry {
				name += "-dry-run"
			}
			t.Run(name, func(t *testing.T) {
				f := fakedns.New(zone)
				f.Seed(libdns.RR{Name: "www", Type: "A", Data: "192.0.2.1", TTL: 300 * time.Second})
				err := tt.run(newOps(f), dry)
				wantCode(t, err, contract.CodeInvalidRequest)
				for _, op := range f.Ops() {
					if op == "append" || op == "delete" || op == "set" {
						t.Fatalf("invalid addition caused a write: %v", f.Ops())
					}
				}
			})
		}
	}
}

func TestAtomicApplyDryRunRejectsInvalidAddition(t *testing.T) {
	if os.Getenv("DNSHELPER_REGRESSION_170") != "1" {
		t.Skip("set DNSHELPER_REGRESSION_170=1 to run pending validation regressions")
	}
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", Data: "192.0.2.1", TTL: 300 * time.Second})
	a := &atomicFake{Fake: f}
	o := &Ops{Provider: a, Zone: zone}
	_, err := o.ApplyChanges(context.Background(), []contract.Record{rec("www", "A", "192.0.2.1")},
		[]contract.Record{rec("www", "A", "not-an-ip")}, true)
	wantCode(t, err, contract.CodeInvalidRequest)
	if a.calls != 0 {
		t.Fatalf("dry run wrote %d atomic changes", a.calls)
	}
}
