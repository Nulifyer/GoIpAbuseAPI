package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sync/singleflight"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProviderQuotaSerializesFreshIPsAndResumes(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", fmt.Sprint(now.Add(time.Hour).Unix()))
		fmt.Fprint(w, `{"data":{"abuseConfidenceScore":0,"totalReports":0}}`)
	}))
	defer srv.Close()
	c := newProviderClient(srv.Client(), srv.URL, newServiceMetrics(), nil)
	c.now = func() time.Time { return now }
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.query(context.Background(), "secret", "8.8.8.8", 90) }()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("upstream calls=%d", calls.Load())
	}
	now = now.Add(time.Hour)
	if _, err := c.query(context.Background(), "secret", "8.8.4.4", 90); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatal("did not resume after reset")
	}
}
func TestProviderOutagePreservesCachedAllowAndBlock(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(429)
	}))
	defer srv.Close()
	cache := &fakeCache{values: map[string]string{}}
	for ip, score := range map[string]int{"1.1.1.1": 0, "9.9.9.9": 100} {
		raw, _ := json.Marshal(abuseResponse(score, 1))
		cache.values["abuseipdb:"+ip] = string(raw)
	}
	m := newServiceMetrics()
	c := newProviderClient(srv.Client(), srv.URL, m, cache)
	handler := &checker{cache: cache, query: c.query, threshold: 25, cacheTTL: time.Hour, metrics: m}
	for _, tc := range []struct {
		ip   string
		code int
	}{{"8.8.8.8", 503}, {"8.8.4.4", 503}, {"1.1.1.1", 200}, {"9.9.9.9", 403}} {
		req := httptest.NewRequest("GET", "/check", nil)
		req.Header.Set("X-Real-Ip", tc.ip)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Fatalf("%s code=%d want %d", tc.ip, rec.Code, tc.code)
		}
		if tc.code == 503 && rec.Header().Get("Retry-After") == "" {
			t.Fatal("missing Retry-After")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
	// A new client restores cooldown from the same persistent cache.
	c2 := newProviderClient(srv.Client(), srv.URL, m, cache)
	_, err := c2.query(context.Background(), "key", "4.2.2.2", 90)
	var unavailable *providerUnavailable
	if !errors.As(err, &unavailable) || !unavailable.suppressed || calls.Load() != 1 {
		t.Fatalf("cooldown not restored: %v calls %d", err, calls.Load())
	}
	var group singleflight.Group
	_, _ = lookupAbuseData(context.Background(), cache, &group, c2.query, logger{}, m, "key", "4.2.2.1", 90, time.Hour)
	families, _ := m.registry.Gather()
	for _, f := range families {
		if f.GetName() == "goipabuse_api_requests_total" {
			for _, v := range f.Metric {
				if v.Counter.GetValue() != 1 {
					t.Fatalf("suppressed lookup counted as API call: %v", f)
				}
			}
		}
	}
}
func TestProviderRecoveryAndMalformedResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		wait   time.Duration
	}{{"server", 500, "", defaultProviderErrorCooldown}, {"auth", 401, "", 5 * time.Minute}, {"invalid_json", 200, "broken", defaultProviderErrorCooldown}, {"missing_score", 200, `{"data":{}}`, defaultProviderErrorCooldown}, {"bad_score", 200, `{"data":{"abuseConfidenceScore":101,"totalReports":0}}`, defaultProviderErrorCooldown}} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Truncate(time.Second)
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls == 1 {
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				} else {
					fmt.Fprint(w, `{"data":{"abuseConfidenceScore":1,"totalReports":2}}`)
				}
			}))
			defer srv.Close()
			c := newProviderClient(srv.Client(), srv.URL, nil, nil)
			c.now = func() time.Time { return now }
			if _, err := c.query(context.Background(), "key", "8.8.8.8", 90); err == nil {
				t.Fatal("failed response allowed")
			}
			if _, err := c.query(context.Background(), "key", "8.8.4.4", 90); err == nil || calls != 1 {
				t.Fatal("cooldown failed")
			}
			now = now.Add(tc.wait - time.Second)
			if _, err := c.query(context.Background(), "key", "8.8.4.4", 90); err == nil || calls != 1 {
				t.Fatal("cooldown ended early")
			}
			now = now.Add(time.Second)
			if got, err := c.query(context.Background(), "key", "8.8.4.4", 90); err != nil || got.Data.AbuseConfidenceScore != 1 || calls != 2 {
				t.Fatalf("recovery %v %v", got, err)
			}
		})
	}
}
func TestProviderCanceledQueueDoesNotSpendQuota(t *testing.T) {
	c := newProviderClient(http.DefaultClient, "http://unused.invalid", nil, nil)
	c.inflight = c.maxConcurrent
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.query(ctx, "key", "8.8.8.8", 90); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestRetryTimeFormats(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, s := range []string{"90", now.Add(90 * time.Second).Format(http.TimeFormat)} {
		if got := retryTime(s, now); !got.Equal(now.Add(90 * time.Second)) {
			t.Fatal(got)
		}
	}
}

func TestQuota429HonorsLongerResetAndPersistsUnknownHeaderFallback(t *testing.T) {
	for _, headers := range []map[string]string{{"Retry-After": "60", "X-RateLimit-Reset": "7200"}, {}} {
		now := time.Unix(3600, 0)
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(429)
		}))
		c := newProviderClient(srv.Client(), srv.URL, nil, nil)
		c.now = func() time.Time { return now }
		_, err := c.query(context.Background(), "key", "8.8.8.8", 90)
		var unavailable *providerUnavailable
		if !errors.As(err, &unavailable) || unavailable.until.Unix() != 7200 {
			t.Fatalf("quota resume=%v err=%v", c.state, err)
		}
		now = time.Unix(7199, 0)
		_, _ = c.query(context.Background(), "key", "8.8.4.4", 90)
		if calls != 1 {
			t.Fatal("lookup issued before cooldown expired")
		}
		srv.Close()
	}
}

func TestProviderTimeoutUsesConfiguredErrorCooldown(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			time.Sleep(200 * time.Millisecond)
		}
		fmt.Fprint(w, `{"data":{"abuseConfidenceScore":7,"totalReports":1}}`)
	}))
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 50 * time.Millisecond
	c := newProviderClient(client, srv.URL, nil, nil)
	c.errorCooldown = 2 * time.Second
	c.now = func() time.Time { return now }

	_, err := c.query(context.Background(), "key", "8.8.8.8", 90)
	var unavailable *providerUnavailable
	if !errors.As(err, &unavailable) || unavailable.reason != "transport" || !unavailable.until.Equal(now.Add(2*time.Second)) {
		t.Fatalf("timeout err=%v", err)
	}
	now = now.Add(time.Second)
	if _, err := c.query(context.Background(), "key", "8.8.4.4", 90); err == nil || calls.Load() != 1 {
		t.Fatalf("lookup issued during cooldown: err=%v calls=%d", err, calls.Load())
	}
	now = now.Add(time.Second)
	got, err := c.query(context.Background(), "key", "8.8.4.4", 90)
	if err != nil || got.Data.AbuseConfidenceScore != 7 {
		t.Fatalf("recovery got=%v err=%v", got, err)
	}
}

func TestProviderQueueWaitIsConfigurable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"abuseConfidenceScore":0,"totalReports":0}}`)
	}))
	defer srv.Close()

	// Another lookup holds the provider slot for 100ms.
	newBusyClient := func(wait time.Duration) *providerClient {
		c := newProviderClient(srv.Client(), srv.URL, nil, nil)
		c.queueWait = wait
		c.maxConcurrent = 1
		c.inflight = 1
		time.AfterFunc(100*time.Millisecond, c.release)
		return c
	}

	_, err := newBusyClient(20*time.Millisecond).query(context.Background(), "key", "1.1.1.1", 90)
	var unavailable *providerUnavailable
	if !errors.As(err, &unavailable) || unavailable.reason != "busy" {
		t.Fatalf("short queue wait err=%v", err)
	}
	if _, err := newBusyClient(5*time.Second).query(context.Background(), "key", "1.0.0.1", 90); err != nil {
		t.Fatalf("queued lookup failed: %v", err)
	}
}

// knownQuota makes the client believe plenty of quota is left.
func knownQuota(c *providerClient, remaining int) {
	c.mu.Lock()
	c.state.Remaining = remaining
	c.loaded = true
	c.mu.Unlock()
}

// concurrencyServer answers after a short delay and records the most requests
// it saw at once.
func concurrencyServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var current, peak atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := current.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
		current.Add(-1)
		fmt.Fprint(w, `{"data":{"abuseConfidenceScore":0,"totalReports":0}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &peak
}

func TestProviderRunsLookupsConcurrently(t *testing.T) {
	srv, peak := concurrencyServer(t)
	c := newProviderClient(srv.Client(), srv.URL, nil, nil)
	knownQuota(c, 500)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.query(context.Background(), "key", fmt.Sprintf("198.51.100.%d", i), 90); err != nil {
				t.Errorf("lookup %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if got := peak.Load(); got != int32(defaultProviderConcurrency) {
		t.Fatalf("peak concurrent lookups = %d, want %d", got, defaultProviderConcurrency)
	}
}

func TestProviderLimitsConcurrencyToRemainingQuota(t *testing.T) {
	for _, tc := range []struct {
		remaining int
		want      int32
	}{{-1, 1}, {2, 2}} {
		srv, peak := concurrencyServer(t)
		c := newProviderClient(srv.Client(), srv.URL, nil, nil)
		knownQuota(c, tc.remaining)
		var wg sync.WaitGroup
		for i := range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = c.query(context.Background(), "key", fmt.Sprintf("198.51.100.%d", i), 90)
			}()
		}
		wg.Wait()
		if got := peak.Load(); got != tc.want {
			t.Fatalf("remaining %d: peak concurrent lookups = %d, want %d", tc.remaining, got, tc.want)
		}
	}
}

func TestProviderTransportErrorKeepsCauseWithoutURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
	}))
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 50 * time.Millisecond
	c := newProviderClient(client, srv.URL, nil, nil)
	_, err := c.query(context.Background(), "key", "203.0.113.9", 90)
	if err == nil {
		t.Fatal("timeout allowed")
	}
	msg := err.Error()
	if !strings.Contains(msg, "transport: ") || !strings.Contains(msg, "awaiting headers") {
		t.Fatalf("error lacks cause: %q", msg)
	}
	if strings.Contains(msg, "203.0.113.9") || strings.Contains(msg, srv.URL) {
		t.Fatalf("error repeats the request URL: %q", msg)
	}
}

func TestProviderLogsStepTimingsForSlowAndFailedLookups(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ipAddress") == "203.0.113.2" {
			time.Sleep(200 * time.Millisecond)
		} else {
			time.Sleep(30 * time.Millisecond)
		}
		fmt.Fprint(w, `{"data":{"abuseConfidenceScore":0,"totalReports":0}}`)
	}))
	defer srv.Close()
	var buf bytes.Buffer
	client := srv.Client()
	client.Timeout = 100 * time.Millisecond
	c := newProviderClient(client, srv.URL, nil, nil)
	c.logger = newLoggerWithWriter(levelInfo, logFormatJSON, &buf)
	c.slowLookup = 20 * time.Millisecond
	c.errorCooldown = time.Millisecond

	if _, err := c.query(context.Background(), "key", "203.0.113.1", 90); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := c.query(context.Background(), "key", "203.0.113.2", 90); err == nil {
		t.Fatal("timeout allowed")
	}
	var lines []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad log line %q", l)
		}
		lines = append(lines, m)
	}
	if len(lines) != 2 {
		t.Fatalf("want a slow line and a failure line, got %d: %s", len(lines), buf.String())
	}
	slow, failed := lines[0], lines[1]
	for _, key := range []string{"total_ms", "connect_ms", "server_ms", "client_ip"} {
		if _, ok := slow[key]; !ok {
			t.Fatalf("slow lookup log lacks %s: %v", key, slow)
		}
	}
	if slow["event"] != "provider_lookup_slow" || slow["level"] != "INFO" || slow["status"] != float64(200) {
		t.Fatalf("slow lookup log: %v", slow)
	}
	if failed["level"] != "WARN" || !strings.Contains(fmt.Sprint(failed["error"]), "Client.Timeout") {
		t.Fatalf("failed lookup log: %v", failed)
	}
	// The request reached the server, so the hang shows up as server time.
	if ms, _ := failed["server_ms"].(float64); ms < 80 {
		t.Fatalf("hang not attributed to the server step: %v", failed)
	}
}
