package dnsops

import (
	"context"
	"errors"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/libdns/libdns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/fakedns"
)

type partialWriteFailure struct {
	*fakedns.Fake
	op     string
	failed bool
}

type unknownWriteFailure struct {
	*fakedns.Fake
}

func (p *unknownWriteFailure) AppendRecords(context.Context, string, []libdns.Record) ([]libdns.Record, error) {
	p.FailOps = map[string]error{"get": errors.New("provider cannot be read")}
	return nil, errors.New("provider connection lost")
}

func warnsAboutUncertainWrite(message string) bool {
	message = strings.ToLower(message)
	return strings.Contains(message, "partial") || strings.Contains(message, "uncertain") ||
		strings.Contains(message, "unknown") ||
		(strings.Contains(message, "check") && strings.Contains(message, "zone")) ||
		(strings.Contains(message, "may") && strings.Contains(message, "chang"))
}

func (p *partialWriteFailure) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if p.op == "append" && !p.failed && len(records) > 1 {
		p.failed = true
		done, err := p.Fake.AppendRecords(ctx, zone, records[:1])
		if err != nil {
			return nil, err
		}
		return done, errors.New("provider failure with test-secret")
	}
	return p.Fake.AppendRecords(ctx, zone, records)
}

func (p *partialWriteFailure) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if p.op == "delete" && !p.failed && len(records) > 1 {
		p.failed = true
		done, err := p.Fake.DeleteRecords(ctx, zone, records[:1])
		if err != nil {
			return nil, err
		}
		return done, errors.New("provider failure with test-secret")
	}
	return p.Fake.DeleteRecords(ctx, zone, records)
}

func TestPartialWriteFailureWarnsWhenZoneChanged(t *testing.T) {
	if os.Getenv("DNSHELPER_REGRESSION_169") != "1" {
		t.Skip("set DNSHELPER_REGRESSION_169=1 to run pending write-failure regressions")
	}
	ctx := context.Background()
	cases := []struct {
		name string
		op   string
		run  func(*Ops) error
	}{
		{"set-append", "append", func(o *Ops) error {
			_, err := o.SetRecords(ctx, []contract.Record{rec("mail", "TXT", "new-one"), rec("mail", "TXT", "new-two")}, contract.ModeRRset, nil, false)
			return err
		}},
		{"apply-append", "append", func(o *Ops) error {
			_, err := o.ApplyChanges(ctx, []contract.Record{rec("mail", "TXT", "old-one"), rec("mail", "TXT", "old-two")}, []contract.Record{rec("mail", "TXT", "new-one"), rec("mail", "TXT", "new-two")}, false)
			return err
		}},
		{"append", "append", func(o *Ops) error {
			_, err := o.AppendRecords(ctx, []contract.Record{rec("mail", "TXT", "new-one"), rec("mail", "TXT", "new-two")}, false)
			return err
		}},
		{"set-delete", "delete", func(o *Ops) error {
			_, err := o.SetRecords(ctx, []contract.Record{rec("mail", "TXT", "new-one")}, contract.ModeRRset, nil, false)
			return err
		}},
		{"apply-delete", "delete", func(o *Ops) error {
			_, err := o.ApplyChanges(ctx, []contract.Record{rec("mail", "TXT", "old-one"), rec("mail", "TXT", "old-two")}, []contract.Record{rec("mail", "TXT", "new-one")}, false)
			return err
		}},
		{"delete", "delete", func(o *Ops) error {
			_, err := o.DeleteRecords(ctx, []contract.Record{rec("mail", "TXT", "old-one"), rec("mail", "TXT", "old-two")}, false)
			return err
		}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			f := fakedns.New(zone)
			f.Seed(txt("mail", "old-one"), txt("mail", "old-two"))
			p := &partialWriteFailure{Fake: f, op: tt.op}
			o := &Ops{Provider: p, Zone: zone, Secrets: []string{"test-secret"}}
			err := tt.run(o)
			if err == nil || !p.failed {
				t.Fatalf("partial %s failure was not reported: %v", tt.op, err)
			}
			message := strings.ToLower(err.Error())
			if strings.Contains(message, "test-secret") {
				t.Fatal("provider error exposed a secret")
			}
			got, readErr := newOps(f).GetRecords(ctx, nil)
			if readErr != nil {
				t.Fatal(readErr)
			}
			sort.Slice(got.Records, func(i, j int) bool {
				return got.Records[i].Data < got.Records[j].Data
			})
			before := []contract.Record{
				{Name: "mail", Type: "TXT", Data: "old-one", TTL: 300},
				{Name: "mail", Type: "TXT", Data: "old-two", TTL: 300},
			}
			if reflect.DeepEqual(got.Records, before) {
				return
			}
			if strings.Contains(message, "left unchanged") || !warnsAboutUncertainWrite(message) {
				t.Fatalf("changed zone without an appropriate warning: %v; records: %+v", err, got.Records)
			}
		})
	}
}

func TestUnverifiableWriteFailureWarnsAboutUnknownOutcome(t *testing.T) {
	if os.Getenv("DNSHELPER_REGRESSION_169") != "1" {
		t.Skip("set DNSHELPER_REGRESSION_169=1 to run pending write-failure regressions")
	}
	f := fakedns.New(zone)
	p := &unknownWriteFailure{Fake: f}
	o := &Ops{Provider: p, Zone: zone}
	_, err := o.AppendRecords(context.Background(), []contract.Record{rec("mail", "TXT", "new")}, false)
	if err == nil || !warnsAboutUncertainWrite(err.Error()) {
		t.Fatalf("unverifiable write failure must warn of an unknown outcome: %v", err)
	}
}
