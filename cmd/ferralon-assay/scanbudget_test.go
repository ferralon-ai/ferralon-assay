package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ferralon-ai/ferralon-assay/assessment"
	"github.com/ferralon-ai/ferralon-assay/buildgraph"
	"github.com/ferralon-ai/ferralon-assay/checkout"
	"github.com/ferralon-ai/ferralon-assay/internal/brand"
	"github.com/ferralon-ai/ferralon-assay/plugin"
	"github.com/ferralon-ai/ferralon-assay/report"
	"github.com/ferralon-ai/ferralon-assay/statestore"
	"github.com/ferralon-ai/ferralon-assay/trigger"
)

func TestScanTimeout_FlagOverEnv(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		env     string
		want    time.Duration
		wantErr bool
	}{
		{name: "unset is no limit"},
		{name: "env", env: "45m", want: 45 * time.Minute},
		{name: "flag over env", args: []string{"-scan-timeout=20m"}, env: "45m", want: 20 * time.Minute},
		{name: "blank flag falls back to env", args: []string{"-scan-timeout= "}, env: "45m", want: 45 * time.Minute},
		{name: "zero is no limit", env: "0", want: 0},
		{name: "zero flag over env", args: []string{"-scan-timeout=0s"}, env: "45m", want: 0},
		{name: "negative rejected", args: []string{"-scan-timeout=-5m"}, wantErr: true},
		{name: "malformed rejected", env: "thirty minutes", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envScanTimeout, tc.env)
			fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
			f := registerRunFlags(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			got, err := f.scanTimeout()
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "want a positive duration") {
					t.Fatalf("err = %v, want a positive-duration error", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("scanTimeout() = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// TestAdvisoryTimeoutEnvName: the variable the CLI reads is the one the report's capped note names.
func TestAdvisoryTimeoutEnvName(t *testing.T) {
	if envAdvisoryTimeout != trigger.EnvAdvisoryTimeout {
		t.Fatalf("envAdvisoryTimeout = %q, trigger.EnvAdvisoryTimeout = %q; want equal", envAdvisoryTimeout, trigger.EnvAdvisoryTimeout)
	}
}

// TestScanLimits_PerAdvisory: the per-advisory limit is a third of the scan's unless set, none
// when the scan has none; the flag beats the environment, and 0 sets no limit.
func TestScanLimits_PerAdvisory(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		env     string
		scan    string
		want    time.Duration
		wantErr bool
	}{
		{name: "a third of the Action default", scan: "15m", want: 5 * time.Minute},
		{name: "scales with the scan limit", args: []string{"-scan-timeout=45m"}, want: 15 * time.Minute},
		{name: "no scan limit, no per-advisory limit"},
		{name: "env", scan: "15m", env: "8m", want: 8 * time.Minute},
		{name: "flag over env", args: []string{"-advisory-timeout=2m"}, scan: "15m", env: "8m", want: 2 * time.Minute},
		{name: "zero is no limit", scan: "15m", env: "0", want: 0},
		{name: "set without a scan limit", env: "4m", want: 4 * time.Minute},
		{name: "negative rejected", args: []string{"-advisory-timeout=-1m"}, wantErr: true},
		{name: "malformed rejected", env: "five", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envScanTimeout, tc.scan)
			t.Setenv(envAdvisoryTimeout, tc.env)
			fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
			f := registerRunFlags(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			_, got, err := f.scanLimits()
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "-advisory-timeout") {
					t.Fatalf("err = %v, want an -advisory-timeout error", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("scanLimits() per-advisory = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// TestScanBudget_Split: analysis ends a reserve before the hard end, which is a tenth of the limit
// capped at 2m; flush ends at the hard end. Without a limit neither has a deadline.
func TestScanBudget_Split(t *testing.T) {
	started := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		timeout      time.Duration
		wantAnalysis time.Duration
	}{
		{timeout: 0},
		{timeout: 5 * time.Minute, wantAnalysis: 4*time.Minute + 30*time.Second},
		{timeout: 20 * time.Minute, wantAnalysis: 18 * time.Minute},
		{timeout: 60 * time.Minute, wantAnalysis: 58 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.timeout.String(), func(t *testing.T) {
			b := newScanBudget(tc.timeout, started, nil, signalFlushWindow, io.Discard, noExit(t))
			defer b.release()
			ad, aok := b.analysis.Deadline()
			fd, fok := b.flush.Deadline()
			if tc.timeout == 0 {
				if aok || fok {
					t.Fatalf("no limit set, yet deadlines analysis=%v flush=%v", ad, fd)
				}
				return
			}
			if !aok || ad != started.Add(tc.wantAnalysis) {
				t.Errorf("analysis deadline = %v, want %v", ad, started.Add(tc.wantAnalysis))
			}
			if !fok || fd != started.Add(tc.timeout) {
				t.Errorf("flush deadline = %v, want %v", fd, started.Add(tc.timeout))
			}
		})
	}
}

// noExit fails the test if the budget exits the process.
func noExit(t *testing.T) func(int) {
	return func(code int) { t.Errorf("exit(%d) called", code) }
}

// TestScanBudget_Stops: the limit and a signal each end analysis with a cause naming the
// remedy, and the flush outlives the stop.
func TestScanBudget_Stops(t *testing.T) {
	cases := []struct {
		name      string
		timeout   time.Duration
		started   time.Time
		signal    bool
		wantCause string
	}{
		{
			name:      "limit passed",
			timeout:   30 * time.Minute,
			started:   time.Now().Add(-29 * time.Minute),
			wantCause: "the scan reached its 30m0s time limit; raise the scan-timeout input",
		},
		{
			name:      "signal, no limit",
			started:   time.Now(),
			signal:    true,
			wantCause: "the scan was stopped before it finished (a job timeout, a cancellation, or an interrupt); if it was a job timeout, raise the job's timeout-minutes",
		},
		{
			name:      "signal inside a limit",
			timeout:   time.Hour,
			started:   time.Now(),
			signal:    true,
			wantCause: "the scan was stopped before it finished",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sigs := make(chan os.Signal, 1)
			var log strings.Builder
			b := newScanBudget(tc.timeout, tc.started, sigs, time.Hour, &log, noExit(t))
			defer b.release()
			if tc.signal {
				sigs <- syscall.SIGINT
			}
			<-b.analysis.Done()
			if got := context.Cause(b.analysis).Error(); !strings.Contains(got, tc.wantCause) {
				t.Errorf("cause = %q, want it to contain %q", got, tc.wantCause)
			}
			if b.flush.Err() != nil {
				t.Errorf("flush ended with analysis: %v", context.Cause(b.flush))
			}
			if tc.signal && !strings.Contains(log.String(), "received interrupt") {
				t.Errorf("stderr = %q, want the signal logged", log.String())
			}
		})
	}
}

// TestScanBudget_SignalFlushWindow: a signal leaves the flush its window, and the window ends it.
func TestScanBudget_SignalFlushWindow(t *testing.T) {
	sigs := make(chan os.Signal, 1)
	b := newScanBudget(0, time.Now(), sigs, 0, io.Discard, noExit(t))
	defer b.release()
	sigs <- syscall.SIGTERM
	<-b.flush.Done()
	if !errors.Is(context.Cause(b.flush), errScanStopped) {
		t.Fatalf("flush cause = %v, want errScanStopped", context.Cause(b.flush))
	}
}

// TestScanBudget_SecondSignalExits: a second signal exits at once with the signal's shell code,
// without waiting for the flush.
func TestScanBudget_SecondSignalExits(t *testing.T) {
	cases := []struct {
		name   string
		second os.Signal
		want   int
	}{
		{name: "interrupt then terminate", second: syscall.SIGTERM, want: 143},
		{name: "interrupt twice", second: syscall.SIGINT, want: 130},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sigs := make(chan os.Signal, 1)
			exited := make(chan int, 1)
			var log strings.Builder
			b := newScanBudget(0, time.Now(), sigs, time.Hour, &log, func(code int) { exited <- code })
			defer b.release()
			sigs <- syscall.SIGINT
			<-b.analysis.Done()
			sigs <- tc.second
			if got := <-exited; got != tc.want {
				t.Fatalf("exit code = %d, want %d", got, tc.want)
			}
			if b.flush.Err() != nil {
				t.Errorf("flush ended before the exit: %v", context.Cause(b.flush))
			}
			if !strings.Contains(log.String(), "again; exiting without publishing") {
				t.Errorf("stderr = %q, want the second signal logged", log.String())
			}
		})
	}
}

// TestRunExit_CutShort: a cut-short scan alone exits zero; a build-graph failure stays red even when
// the scan was also cut short.
func TestRunExit_CutShort(t *testing.T) {
	failed := &jvmGraph{source: report.BuildGraphSourceOff, failure: &buildgraph.Failure{Kind: buildgraph.KindToolFailed, Detail: "signal: killed"}}
	cases := []struct {
		name    string
		graph   *jvmGraph
		wantErr bool
	}{
		{name: "cut short, no graph"},
		{name: "cut short, graph resolved", graph: &jvmGraph{source: report.BuildGraphSourceOff}},
		{name: "cut short during the graph", graph: failed, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := runExit(tc.graph, nil); (err != nil) != tc.wantErr {
				t.Fatalf("runExit = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestWriteScanTruncated(t *testing.T) {
	cut := &report.Report{Partiality: []report.PartialityNote{{Reason: report.ReasonScanCutShort}}}
	other := &report.Report{Partiality: []report.PartialityNote{{Reason: report.ReasonBuildContextNotCompared}}}
	cases := []struct {
		name        string
		rep         *report.Report
		unwritable  bool
		want        string
		wantWarning bool
	}{
		{name: "cut short", rep: cut, want: "scan-truncated=true\n"},
		{name: "another limit", rep: other, want: "scan-truncated=false\n"},
		{name: "heartbeat", rep: nil, want: "scan-truncated=false\n"},
		{name: "unwritable output is logged, not returned", rep: cut, unwritable: true, wantWarning: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "output")
			if tc.unwritable {
				if err := os.Mkdir(out, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv(envGitHubOut, out)
			var log strings.Builder
			writeScanTruncated(scanTruncated(tc.rep), &log)
			if got := strings.HasPrefix(log.String(), "warning: scan-truncated step output: "); got != tc.wantWarning {
				t.Fatalf("log = %q, want warning %v", log.String(), tc.wantWarning)
			}
			if tc.unwritable {
				return
			}
			got, err := os.ReadFile(out)
			if err != nil || string(got) != tc.want {
				t.Fatalf("step output = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestPhaseTimer_Advisories(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	// 20 advisories: GO-0..GO-17 at 10..27 ms, and two cold ones. Nearest-rank p95 of 20 is the 19th.
	var many []advisoryTime
	for i := 0; i < 18; i++ {
		many = append(many, advisoryTime{fmt.Sprintf("GO-%d", i), ms(10 + i), ""})
	}
	many = append(many, advisoryTime{"GO-COLD-B", 50 * time.Second, ""}, advisoryTime{"GO-COLD-A", 57 * time.Second, ""})
	cases := []struct {
		name  string
		times []advisoryTime
		want  string
	}{
		{name: "none assessed"},
		{name: "odd", times: []advisoryTime{{"A", 3 * time.Second, ""}, {"B", time.Second, ""}, {"C", 2 * time.Second, ""}},
			want: brand.Name + ": time: advisories 3 assessed, p50 2s, p95 3s, max 3s\n" +
				brand.Name + ": time: slowest advisories: A 3s, C 2s, B 1s\n"},
		{name: "even takes the lower middle", times: []advisoryTime{{"A", 4 * time.Second, ""}, {"B", time.Second, ""}, {"C", 2 * time.Second, ""}, {"D", 3 * time.Second, ""}},
			want: brand.Name + ": time: advisories 4 assessed, p50 2s, p95 4s, max 4s\n" +
				brand.Name + ": time: slowest advisories: A 4s, D 3s, C 2s, B 1s\n"},
		{name: "one id from two sources is told apart, a lone id is not", times: []advisoryTime{{"GO-1", 2 * time.Second, "osv"}, {"GO-1", 3 * time.Second, "ghsa"}, {"GO-2", time.Second, "osv"}},
			want: brand.Name + ": time: advisories 3 assessed, p50 2s, p95 3s, max 3s\n" +
				brand.Name + ": time: slowest advisories: GO-1 (ghsa) 3s, GO-1 (osv) 2s, GO-2 1s\n"},
		{name: "two cold advisories among many warm ones, ties broken by id", times: append(many, advisoryTime{"GO-17b", ms(27), ""}),
			want: brand.Name + ": time: advisories 21 assessed, p50 20ms, p95 50s, max 57s\n" +
				brand.Name + ": time: slowest advisories: GO-COLD-A 57s, GO-COLD-B 50s, GO-17 27ms, GO-17b 27ms, GO-16 26ms\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var w strings.Builder
			p := &phaseTimer{w: &w}
			p.observe("inventory", 1500*time.Millisecond)
			for _, a := range tc.times {
				p.observe("advisory", a.d) // the phase hook alone must not collect
				p.observeAdvisory(assessment.VulnRef{ID: a.id, Source: a.src}, a.d)
			}
			p.logAdvisories()
			want := brand.Name + ": time: inventory 1.5s\n" + tc.want
			if w.String() != want {
				t.Fatalf("stderr = %q, want %q", w.String(), want)
			}
		})
	}
}

// TestCutWorkSet: the notes a stop causes give way to one scan_cut_short note naming the cause;
// limits the stop cannot have caused are kept.
func TestCutWorkSet(t *testing.T) {
	stop := errors.New("test stop")
	policy := report.PartialityNote{Reason: reasonWorkSetPolicyNotEnumerable}
	cut := report.PartialityNote{Reason: report.ReasonScanCutShort, Ecosystem: "Go", Detail: "the scan stopped while choosing advisories, so some it would have assessed may be missing: test stop"}
	cases := []struct {
		name string
		in   []report.PartialityNote
		want []report.PartialityNote
	}{
		{name: "no notes", want: []report.PartialityNote{cut}},
		{
			name: "stop-caused notes dropped",
			in: []report.PartialityNote{
				{Reason: reasonWorkSetNoInventory, Ecosystem: "Go"},
				{Reason: reasonWorkSetNotWidened, Ecosystem: "Go"},
				{Reason: reasonWorkSetDependencyUnreadable, Ecosystem: "Go", Package: "example.com/a"},
			},
			want: []report.PartialityNote{cut},
		},
		{name: "other limits kept", in: []report.PartialityNote{policy, {Reason: reasonWorkSetNotWidened}}, want: []report.PartialityNote{policy, cut}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := cutWorkSet(workSet{ecosystem: "Go", partiality: tc.in, unreadable: []string{"example.com/a"}}, stop)
			if !reflect.DeepEqual(got.partiality, tc.want) {
				t.Errorf("partiality = %+v, want %+v", got.partiality, tc.want)
			}
			if got.unreadable != nil {
				t.Errorf("unreadable = %v, want none: the stop, not the reader, failed them", got.unreadable)
			}
		})
	}
}

// TestScanWorkSet_Stopped: a stop during selection keeps what was chosen and discloses the stop, or,
// when nothing was chosen, fails naming the stop rather than an empty work set.
func TestScanWorkSet_Stopped(t *testing.T) {
	cases := []struct {
		name    string
		empty   bool
		wantErr string
	}{
		{name: "floor chosen before the stop"},
		{name: "nothing chosen", empty: true, wantErr: "the scan stopped while choosing advisories, before any was chosen: test stop"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trapEgress(t)
			f := runFlagsFor(t)
			acq := treeFor(t, checkout.LangGo, true)
			if tc.empty {
				acq = emptyFloorFor(t, checkout.LangGo, false)
			}
			ctx, cancel := context.WithCancelCause(context.Background())
			cancel(errors.New("test stop"))
			ws, err := f.scanWorkSet(ctx, acq)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || len(ws.advisories) == 0 {
				t.Fatalf("scanWorkSet = %d advisories, %v; want the floor", len(ws.advisories), err)
			}
			if !scanTruncated(&report.Report{Partiality: ws.partiality}) {
				t.Errorf("partiality = %+v, want a scan_cut_short note", ws.partiality)
			}
		})
	}
}

// TestWarnNoInventory: a heartbeat with nothing to query is annotated; any other is not.
func TestWarnNoInventory(t *testing.T) {
	cases := []struct {
		name string
		res  trigger.CVEWatchResult
		want bool
	}{
		{name: "heartbeat over an SBOM", res: trigger.CVEWatchResult{Heartbeat: true, Truncated: true}},
		{name: "heartbeat with no inventory", res: trigger.CVEWatchResult{Heartbeat: true, Truncated: true, NoInventory: true}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var w strings.Builder
			warnNoInventory(&w, &tc.res)
			got := strings.HasPrefix(w.String(), "::warning title="+brand.Name+"::cve-watch has nothing to query")
			if got != tc.want || (!tc.want && w.Len() != 0) {
				t.Fatalf("output = %q, want warning %v", w.String(), tc.want)
			}
		})
	}
}

// TestWarnUnqueried: a heartbeat whose stored Report left nested Go modules out says it is partial
// and names them; any other says nothing.
func TestWarnUnqueried(t *testing.T) {
	nested := report.PartialityNote{Reason: plugin.PartialReasonNestedModule, Ecosystem: "Go", Path: "exporter/b, receiver/a"}
	cases := []struct {
		name string
		res  trigger.CVEWatchResult
		want string // a substring of the output line; "" for no output
	}{
		{name: "complete heartbeat", res: trigger.CVEWatchResult{Heartbeat: true}},
		{name: "nested modules unqueried", res: trigger.CVEWatchResult{Heartbeat: true, Unqueried: []report.PartialityNote{nested}},
			want: "not queried: exporter/b, receiver/a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, annotations strings.Builder
			warnUnqueried(&out, &annotations, &tc.res)
			if tc.want == "" {
				if out.Len()+annotations.Len() != 0 {
					t.Fatalf("output %q, annotations %q; want none", out.String(), annotations.String())
				}
				return
			}
			if !strings.Contains(out.String(), tc.want) || !strings.HasPrefix(annotations.String(), "::warning title="+brand.Name+"::cve-watch is partial") {
				t.Fatalf("output %q, annotations %q; want %q and a warning", out.String(), annotations.String(), tc.want)
			}
		})
	}
}

// TestMarkIfStopped: an error that ends a stopped run sets scan-truncated=true; an error with no
// stop, or a stopped run that carries on, leaves the output alone.
func TestMarkIfStopped(t *testing.T) {
	fail := errors.New("selection failed")
	cases := []struct {
		name    string
		stopped bool
		err     error
		want    string
	}{
		{name: "stopped and failed", stopped: true, err: fail, want: "scan-truncated=true\n"},
		{name: "failed without a stop", err: fail},
		{name: "stopped, no error", stopped: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "output")
			t.Setenv(envGitHubOut, out)
			analysis, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.stopped {
				cancel()
			}
			if err := markIfStopped(analysis, tc.err); err != tc.err {
				t.Fatalf("markIfStopped = %v, want %v", err, tc.err)
			}
			got, err := os.ReadFile(out)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("step output = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRunCVEWatch_HeartbeatScanTruncated: a heartbeat over a stored report sets scan-truncated from
// that report, true when the scan that stored it was cut short and false when it was not.
func TestRunCVEWatch_HeartbeatScanTruncated(t *testing.T) {
	cases := []struct {
		name  string
		notes []report.PartialityNote
		want  string
	}{
		{name: "stored scan cut short", notes: []report.PartialityNote{{Reason: report.ReasonScanCutShort, Detail: "test stop"}}, want: "scan-truncated=true\n"},
		{name: "stored scan complete", want: "scan-truncated=false\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trapEgress(t)
			t.Setenv(envLinkToConsole, "")
			out := filepath.Join(t.TempDir(), "output")
			t.Setenv(envGitHubOut, out)

			target := t.TempDir()
			if err := os.WriteFile(filepath.Join(target, "go.mod"), []byte(fixtureGoMod), 0o600); err != nil {
				t.Fatal(err)
			}
			stateDir := t.TempDir()
			if err := gitInitBare(stateDir); err != nil {
				t.Fatal(err)
			}
			// An empty SBOM keeps the heartbeat off the network: there is nothing to query.
			store := statestore.NewGitRefStore(statestore.Config{GitDir: stateDir})
			if _, err := store.Write(context.Background(), &statestore.State{Report: &report.Report{SchemaVersion: report.SchemaVersion, Partiality: tc.notes}}); err != nil {
				t.Fatal(err)
			}

			if err := runCVEWatch([]string{"-target", target, "-plugin-go", "/fake/bin", "-build-graph", "off", "-git-dir", stateDir,
				"-advisory-corpus", filepath.Join("..", "..", "pipeline", "testdata", "advisory_source")}); err != nil {
				t.Fatalf("runCVEWatch = %v", err)
			}
			got, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("step output = %q, want %q", got, tc.want)
			}
		})
	}
}

// The Action bounds a scan at 15m unless the scan-timeout input says otherwise, and reaches the
// scanner only through ASSAY_SCAN_TIMEOUT; the default must parse to that limit.
func TestActionScanTimeoutDefault(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Inputs map[string]struct {
			Default string `yaml:"default"`
		} `yaml:"inputs"`
	}
	if err := yaml.Unmarshal(body, &action); err != nil {
		t.Fatal(err)
	}
	in, ok := action.Inputs["scan-timeout"]
	if !ok {
		t.Fatal("action.yml has no scan-timeout input")
	}
	if in.Default != "15m" {
		t.Fatalf("scan-timeout default = %q, want 15m", in.Default)
	}
	if want := envScanTimeout + ": ${{ inputs.scan-timeout || '15m' }}"; !strings.Contains(string(body), want) {
		t.Fatalf("action.yml does not forward the input as %q", want)
	}
	t.Setenv(envScanTimeout, in.Default)
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	f := registerRunFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if got, err := f.scanTimeout(); err != nil || got != 15*time.Minute {
		t.Fatalf("scanTimeout() on the Action default = %v, %v; want 15m", got, err)
	}
	adv, ok := action.Inputs["advisory-timeout"]
	if !ok || adv.Default != "" {
		t.Fatalf("advisory-timeout input = %+v (present %v), want one defaulting empty", adv, ok)
	}
	if want := envAdvisoryTimeout + ": ${{ inputs.advisory-timeout }}"; !strings.Contains(string(body), want) {
		t.Fatalf("action.yml does not forward the input as %q", want)
	}
}
