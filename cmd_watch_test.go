package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type fakeWatchClock struct {
	now           time.Time
	sleeps        int
	cancel        context.CancelFunc
	cancelOnSleep int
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
