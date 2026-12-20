package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	checker "github.com/systeampl/certops/internal/check"
)

type fakeWatchClock struct {
	now           time.Time
	sleeps        int
	cancel        context.CancelFunc
	cancelOnSleep int
	// expire fires the --watch-timeout context; the fake never fires it on
	// its own.
	expire context.CancelFunc
}

func (c *fakeWatchClock) clock() watchClock {
	return watchClock{
		now: func() time.Time { return c.now },
		sleep: func(_ context.Context, d time.Duration) bool {
			c.sleeps++
			if c.cancelOnSleep > 0 && c.sleeps == c.cancelOnSleep {
				c.cancel()
				return false
			}
			c.now = c.now.Add(d)
			return true
		},
		withTimeout: func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
			timeoutCtx, cancel := context.WithCancel(ctx)
			c.expire = cancel
			return timeoutCtx, cancel
		},
	}
}

// scriptedRun returns the exit codes in order, repeating the last one.
func scriptedRun(codes ...int) (watchRun, *int) {
	calls := 0
	return func(context.Context) (any, int) {
		code := codes[len(codes)-1]
		if calls < len(codes) {
			code = codes[calls]
		}
		calls++
		return map[string]int{"call": calls}, code
	}, &calls
}

func noEmit(int, time.Time, any, int) {}

func newFakeClock() *fakeWatchClock {
	return &fakeWatchClock{now: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
}

func TestWatchLoopMaxIterationsReturnsLastExitCode(t *testing.T) {
	for _, last := range []int{0, 1} {
		run, calls := scriptedRun(0, 1, last)
		code, err := watchLoop(context.Background(), watchConfig{Enabled: true, Interval: time.Second, MaxIterations: 3}, newFakeClock().clock(), run, noEmit)
		if err != nil || code != last || *calls != 3 {
			t.Fatalf("last=%d: code=%d err=%v calls=%d", last, code, err, *calls)
		}
	}
}

func TestWatchLoopTimeoutReturnsLastExitCode(t *testing.T) {
	run, calls := scriptedRun(1)
	code, err := watchLoop(context.Background(), watchConfig{Enabled: true, Interval: 10 * time.Second, Timeout: 25 * time.Second}, newFakeClock().clock(), run, noEmit)
	// Rounds at t=0s, 10s and 20s; the next one (30s) would pass the deadline.
	if err != nil || code != 1 || *calls != 3 {
		t.Fatalf("code=%d err=%v calls=%d", code, err, *calls)
	}
}

func TestWatchLoopUntilOK(t *testing.T) {
	run, calls := scriptedRun(1, 1, 0)
	code, err := watchLoop(context.Background(), watchConfig{Enabled: true, UntilOK: true, Interval: time.Second}, newFakeClock().clock(), run, noEmit)
	if err != nil || code != 0 || *calls != 3 {
		t.Fatalf("healthy: code=%d err=%v calls=%d", code, err, *calls)
	}

	run, _ = scriptedRun(1)
	code, err = watchLoop(context.Background(), watchConfig{Enabled: true, UntilOK: true, Interval: time.Second, MaxIterations: 2}, newFakeClock().clock(), run, noEmit)
	if code != 1 || err == nil || err.Error() != "condition not healthy after 2 iteration(s)" {
		t.Fatalf("max iterations: code=%d err=%v", code, err)
	}

	run, _ = scriptedRun(1)
	code, err = watchLoop(context.Background(), watchConfig{Enabled: true, UntilOK: true, Interval: 10 * time.Second, Timeout: 15 * time.Second}, newFakeClock().clock(), run, noEmit)
	if code != 1 || err == nil || err.Error() != "condition not healthy before timeout" {
		t.Fatalf("timeout: code=%d err=%v", code, err)
	}
}

func TestWatchLoopCancelDuringSleepReturnsLastExitCode(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := newFakeClock()
	clock.cancel, clock.cancelOnSleep = cancel, 2
	run, calls := scriptedRun(0, 1)
	code, err := watchLoop(ctx, watchConfig{Enabled: true, Interval: time.Second}, clock.clock(), run, noEmit)
	if err != nil || code != 1 || *calls != 2 {
		t.Fatalf("code=%d err=%v calls=%d", code, err, *calls)
	}
}

func TestWatchLoopDiscardsIterationCutShortByCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls, emitted := 0, 0
	run := func(context.Context) (any, int) {
		calls++
		if calls == 2 {
			cancel()
			return nil, 2
		}
		return nil, 1
	}
	code, err := watchLoop(ctx, watchConfig{Enabled: true, Interval: time.Second}, newFakeClock().clock(), run, func(int, time.Time, any, int) { emitted++ })
	if err != nil || code != 1 || emitted != 1 {
		t.Fatalf("code=%d err=%v emitted=%d", code, err, emitted)
	}
}

// expiringRun returns the given codes in order; on call expireOn it fires the
// fake watch timeout mid-round and returns code 0 as a would-be clean result.
func expiringRun(clock *fakeWatchClock, expireOn int, codes ...int) watchRun {
	calls := 0
	return func(context.Context) (any, int) {
		calls++
		if calls == expireOn {
			clock.expire()
			return nil, 0
		}
		return nil, codes[calls-1]
	}
}

func TestWatchLoopTimeoutMidRoundDiscardsRound(t *testing.T) {
	cases := []struct {
		name    string
		untilOK bool
		codes   []int
		code    int
		err     string
		emitted int
	}{
		{name: "plain keeps last completed code", codes: []int{1}, code: 1, emitted: 1},
		{name: "until-ok unhealthy", untilOK: true, codes: []int{1}, code: 1, err: "condition not healthy before timeout", emitted: 1},
		{name: "no completed round", code: 2, err: "watch timeout reached before the first round completed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeClock()
			emitted := 0
			run := expiringRun(clock, len(tc.codes)+1, tc.codes...)
			cfg := watchConfig{Enabled: true, UntilOK: tc.untilOK, Interval: time.Second, Timeout: time.Hour}
			code, err := watchLoop(context.Background(), cfg, clock.clock(), run, func(int, time.Time, any, int) { emitted++ })
			gotErr := ""
			if err != nil {
				gotErr = err.Error()
			}
			if code != tc.code || gotErr != tc.err || emitted != tc.emitted {
				t.Fatalf("code=%d err=%q emitted=%d", code, gotErr, emitted)
			}
		})
	}
}

// stallingTLSServer accepts TCP connections and never answers the TLS
// handshake, like a target with a hung TLS stack.
func stallingTLSServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	return ln.Addr().String()
}

func TestWatchTimeoutCancelsSlowTLSRound(t *testing.T) {
	address := stallingTLSServer(t)
	run := func(ctx context.Context) (any, int) {
		reports := []checker.Report{checker.Run(ctx, "localhost", address, checker.Options{Timeout: time.Minute})}
		return reports, exitForReports(reports, "warn")
	}
	emitted := 0
	start := time.Now()
	code, err := watchLoop(context.Background(), watchConfig{Enabled: true, Interval: time.Second, Timeout: 200 * time.Millisecond}, realWatchClock(), run, func(int, time.Time, any, int) { emitted++ })
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("watch ran %s past a 200ms --watch-timeout", elapsed)
	}
	if code != 2 || err == nil || err.Error() != "watch timeout reached before the first round completed" || emitted != 0 {
		t.Fatalf("code=%d err=%v emitted=%d", code, err, emitted)
	}
}

func TestWatchTimeoutCancelsSlowSecondRound(t *testing.T) {
	for _, untilOK := range []bool{false, true} {
		calls, emitted := 0, 0
		run := func(ctx context.Context) (any, int) {
			calls++
			if calls == 1 {
				return nil, 1
			}
			<-ctx.Done()
			return nil, 0
		}
		start := time.Now()
		cfg := watchConfig{Enabled: true, UntilOK: untilOK, Interval: 10 * time.Millisecond, Timeout: 200 * time.Millisecond}
		code, err := watchLoop(context.Background(), cfg, realWatchClock(), run, func(int, time.Time, any, int) { emitted++ })
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("untilOK=%v: watch ran %s past a 200ms --watch-timeout", untilOK, elapsed)
		}
		if code != 1 || calls != 2 || emitted != 1 || (err != nil) != untilOK {
			t.Fatalf("untilOK=%v: code=%d err=%v calls=%d emitted=%d", untilOK, code, err, calls, emitted)
		}
	}
}

func emitRounds(t *testing.T, format outputFormat) string {
	t.Helper()
	var buf bytes.Buffer
	emit := watchEmitter(&buf, format, func(any) { t.Fatal("text renderer used for structured output") })
	at := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	emit(1, at, map[string]string{"status": "warn"}, 1)
	emit(2, at.Add(time.Second), map[string]string{"status": "ok"}, 0)
	return buf.String()
}

func TestWatchEmitterYAMLSeparatesDocuments(t *testing.T) {
	out := emitRounds(t, outputYAML)
	if !strings.HasPrefix(out, "---\n") || strings.Count(out, "---\n") != 2 {
		t.Fatalf("missing document separators:\n%s", out)
	}
	dec := yaml.NewDecoder(strings.NewReader(out))
	var docs []map[string]any
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, doc)
	}
	if len(docs) != 2 || docs[0]["iteration"] != 1 || docs[0]["healthy"] != false || docs[1]["healthy"] != true {
		t.Fatalf("docs = %+v", docs)
	}
}

func TestWatchEmitterJSONOneObjectPerLine(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(emitRounds(t, outputJSON), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %q", lines)
	}
	for i, line := range lines {
		var doc map[string]any
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if doc["iteration"] != float64(i+1) {
			t.Fatalf("line %d = %v", i, doc)
		}
	}
}

func TestWatchEmitterText(t *testing.T) {
	var buf bytes.Buffer
	rendered := 0
	emit := watchEmitter(&buf, outputRaw, func(any) { rendered++ })
	at := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	emit(1, at, nil, 0)
	emit(2, at, nil, 0)
	if rendered != 2 || !strings.Contains(buf.String(), "iteration 2") {
		t.Fatalf("rendered=%d out=%q", rendered, buf.String())
	}
}
