package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"golang.org/x/sync/singleflight"
)

type fakeCache struct {
	mu      sync.Mutex
	values  map[string]string
	getErr  error
	setErr  error
	deleteN int
	setN    int
}

func (c *fakeCache) Get(_ context.Context, key string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.getErr != nil {
		return "", c.getErr
	}
	value, ok := c.values[key]
	if !ok {
		return "", redis.Nil
	}
	return value, nil
}

func (c *fakeCache) Set(_ context.Context, key, value string, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setN++
	if c.setErr != nil {
		return c.setErr
	}
	c.values[key] = value
	return nil
}

func (c *fakeCache) Del(_ context.Context, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deleteN++
	delete(c.values, key)
	return nil
}

func abuseResponse(score, reports int) abuseResp {
	var response abuseResp
	response.Data.AbuseConfidenceScore = score
	response.Data.TotalReports = reports
	return response
}

func TestLookupAbuseDataTreatsInvalidCacheAsMiss(t *testing.T) {
	cache := &fakeCache{values: map[string]string{"abuseipdb:203.0.113.10": "not-json"}}
	var group singleflight.Group
	var queryN atomic.Int32
	want := abuseResponse(42, 3)

	got, err := lookupAbuseData(
		context.Background(), cache, &group,
		func(context.Context, string, string, int) (abuseResp, error) {
			queryN.Add(1)
			return want, nil
		},
		logger{level: levelError}, nil, "key", "203.0.113.10", 90, time.Hour,
	)
	if err != nil {
		t.Fatalf("lookupAbuseData() error = %v", err)
	}
	if got.response != want {
		t.Fatalf("lookupAbuseData() response = %+v, want %+v", got.response, want)
	}
	if got.source != lookupSourceAPI {
		t.Fatalf("lookupAbuseData() source = %q, want %q", got.source, lookupSourceAPI)
	}
	if queryN.Load() != 1 {
		t.Fatalf("query count = %d, want 1", queryN.Load())
	}
	if cache.deleteN != 1 {
		t.Fatalf("cache delete count = %d, want 1", cache.deleteN)
	}
	if cache.setN != 1 {
		t.Fatalf("cache set count = %d, want 1", cache.setN)
	}
}

func TestLookupAbuseDataCoalescesConcurrentMisses(t *testing.T) {
	cache := &fakeCache{values: make(map[string]string)}
	var group singleflight.Group
	var queryN atomic.Int32
	queryStarted := make(chan struct{})
	releaseQuery := make(chan struct{})
	query := func(context.Context, string, string, int) (abuseResp, error) {
		if queryN.Add(1) == 1 {
			close(queryStarted)
		}
		<-releaseQuery
		return abuseResponse(7, 1), nil
	}

	const requests = 32
	start := make(chan struct{})
	errs := make(chan error, requests)
	var wg sync.WaitGroup
	for range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := lookupAbuseData(
				context.Background(), cache, &group, query,
				logger{level: levelError}, nil, "key", "203.0.113.20", 90, time.Hour,
			)
			errs <- err
		}()
	}

	close(start)
	<-queryStarted
	close(releaseQuery)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("lookupAbuseData() error = %v", err)
		}
	}
	if queryN.Load() != 1 {
		t.Fatalf("query count = %d, want 1", queryN.Load())
	}
}

func TestLookupAbuseDataReturnsDataWhenCacheWriteFails(t *testing.T) {
	cache := &fakeCache{values: make(map[string]string), setErr: errors.New("read only")}
	var group singleflight.Group
	want := abuseResponse(12, 2)

	got, err := lookupAbuseData(
		context.Background(), cache, &group,
		func(context.Context, string, string, int) (abuseResp, error) { return want, nil },
		logger{level: levelError}, nil, "key", "203.0.113.30", 90, time.Hour,
	)
	if err != nil {
		t.Fatalf("lookupAbuseData() error = %v", err)
	}
	if got.response != want {
		t.Fatalf("lookupAbuseData() response = %+v, want %+v", got.response, want)
	}
	if got.source != lookupSourceAPI {
		t.Fatalf("lookupAbuseData() source = %q, want %q", got.source, lookupSourceAPI)
	}
}

func TestLookupAbuseDataReportsCacheSource(t *testing.T) {
	cache := &fakeCache{
		values: map[string]string{
			"abuseipdb:203.0.113.40": `{"data":{"abuseConfidenceScore":18,"totalReports":4}}`,
		},
	}
	var group singleflight.Group

	got, err := lookupAbuseData(
		context.Background(), cache, &group,
		func(context.Context, string, string, int) (abuseResp, error) {
			t.Fatal("query called for cache hit")
			return abuseResp{}, nil
		},
		logger{level: levelError}, nil, "key", "203.0.113.40", 90, time.Hour,
	)
	if err != nil {
		t.Fatalf("lookupAbuseData() error = %v", err)
	}
	if got.response != abuseResponse(18, 4) {
		t.Fatalf("lookupAbuseData() response = %+v", got.response)
	}
	if got.source != lookupSourceCache {
		t.Fatalf("lookupAbuseData() source = %q, want %q", got.source, lookupSourceCache)
	}
}

func TestClientIP(t *testing.T) {
	tests := []struct {
		name       string
		realIP     string
		forwarded  string
		remoteAddr string
		want       string
	}{
		{name: "real IP", realIP: "203.0.113.1", forwarded: "203.0.113.2", remoteAddr: "203.0.113.3:1234", want: "203.0.113.1"},
		{name: "first forwarded IP", forwarded: "203.0.113.2, 10.0.0.1", remoteAddr: "203.0.113.3:1234", want: "203.0.113.2"},
		{name: "remote address", remoteAddr: "203.0.113.3:1234", want: "203.0.113.3"},
		{name: "unqualified remote address", remoteAddr: "203.0.113.4", want: "203.0.113.4"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://example.com/check", nil)
			req.RemoteAddr = tt.remoteAddr
			req.Header.Set("X-Real-IP", tt.realIP)
			req.Header.Set("X-Forwarded-For", tt.forwarded)
			if got := clientIP(req); got != tt.want {
				t.Fatalf("clientIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIPInCIDRs(t *testing.T) {
	_, privateNetwork, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}

	if !ipInCIDRs(net.ParseIP("10.1.2.3"), []*net.IPNet{privateNetwork}) {
		t.Fatal("private IP was not matched")
	}
	if ipInCIDRs(net.ParseIP("203.0.113.1"), []*net.IPNet{privateNetwork}) {
		t.Fatal("public IP matched private CIDR")
	}
}

func TestIsBlocked(t *testing.T) {
	tests := []struct {
		score, threshold int
		want             bool
	}{
		{score: 24, threshold: 25, want: false},
		{score: 25, threshold: 25, want: true},
		{score: 100, threshold: 25, want: true},
	}

	for _, tt := range tests {
		if got := isBlocked(tt.score, tt.threshold); got != tt.want {
			t.Fatalf("isBlocked(%d, %d) = %t, want %t", tt.score, tt.threshold, got, tt.want)
		}
	}
}

func TestCheckerReturnsDecisionHeadersAndStructuredContext(t *testing.T) {
	cache := &fakeCache{
		values: map[string]string{
			"abuseipdb:203.0.113.50": `{"data":{"abuseConfidenceScore":42,"totalReports":9}}`,
		},
	}
	var logs bytes.Buffer
	handler := &checker{
		threshold: 25,
		maxAge:    90,
		cacheTTL:  time.Hour,
		cache:     cache,
		query: func(context.Context, string, string, int) (abuseResp, error) {
			t.Fatal("query called for cache hit")
			return abuseResp{}, nil
		},
		logger: newLoggerWithWriter(levelInfo, logFormatJSON, &logs),
	}

	req := httptest.NewRequest(http.MethodGet, "http://auth/check", nil)
	req.Header.Set("X-Real-IP", "203.0.113.50")
	req.Header.Set("X-Forwarded-Host", "Example.COM")
	req.Header.Set("X-Forwarded-Method", "post")
	req.Header.Set("X-Forwarded-Uri", "/login?token=secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
	wantHeaders := map[string]string{
		headerAbuseDecision: "blocked",
		headerAbuseSource:   "cache",
		headerAbuseScore:    "42",
		headerAbuseReports:  "9",
	}
	for name, want := range wantHeaders {
		if got := recorder.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	var entry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &entry); err != nil {
		t.Fatalf("decode JSON log: %v\n%s", err, logs.String())
	}
	wantFields := map[string]any{
		"event":     "auth_decision",
		"decision":  "blocked",
		"source":    "cache",
		"client_ip": "203.0.113.50",
		"host":      "example.com",
		"method":    "POST",
		"path":      "/login",
	}
	for name, want := range wantFields {
		if got := entry[name]; got != want {
			t.Errorf("log field %s = %#v, want %#v", name, got, want)
		}
	}
	if strings.Contains(logs.String(), "secret") {
		t.Fatal("sanitized log contains query parameter value")
	}
}

func TestCheckerReportsCIDRBypass(t *testing.T) {
	_, privateNetwork, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	handler := &checker{
		threshold: 25,
		skipCIDRs: []*net.IPNet{privateNetwork},
		logger:    newLoggerWithWriter(levelError, logFormatText, io.Discard),
	}
	req := httptest.NewRequest(http.MethodGet, "http://auth/check", nil)
	req.Header.Set("X-Real-IP", "10.1.2.3")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if got := recorder.Header().Get(headerAbuseDecision); got != "allowed" {
		t.Fatalf("%s = %q, want allowed", headerAbuseDecision, got)
	}
	if got := recorder.Header().Get(headerAbuseSource); got != "cidr" {
		t.Fatalf("%s = %q, want cidr", headerAbuseSource, got)
	}
}

func TestCheckerSkipsListedHosts(t *testing.T) {
	cache := &fakeCache{
		values: map[string]string{
			"abuseipdb:203.0.113.50": `{"data":{"abuseConfidenceScore":100,"totalReports":50}}`,
		},
	}
	handler := &checker{
		threshold: 25,
		cacheTTL:  time.Hour,
		skipHosts: map[string]struct{}{"example.com": {}},
		cache:     cache,
		query: func(context.Context, string, string, int) (abuseResp, error) {
			t.Fatal("query called")
			return abuseResp{}, nil
		},
		logger: newLoggerWithWriter(levelError, logFormatText, io.Discard),
	}
	for host, want := range map[string]int{
		"Example.COM":      http.StatusOK,
		"example.com:443":  http.StatusOK,
		"example.com.":     http.StatusOK,
		"www.example.com":  http.StatusForbidden,
		"example.com.evil": http.StatusForbidden,
		"":                 http.StatusForbidden,
	} {
		req := httptest.NewRequest(http.MethodGet, "http://auth/check", nil)
		req.Header.Set("X-Real-IP", "203.0.113.50")
		if host != "" {
			req.Header.Set("X-Forwarded-Host", host)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		if recorder.Code != want {
			t.Errorf("host %q: status = %d, want %d", host, recorder.Code, want)
		}
		if want == http.StatusOK {
			if got := recorder.Header().Get(headerAbuseSource); got != "host" {
				t.Errorf("host %q: %s = %q, want host", host, headerAbuseSource, got)
			}
		}
	}
}

func TestMustParseHosts(t *testing.T) {
	t.Setenv("SKIP_HOSTS", " Example.com, www.example.com. ,,")
	got := mustParseHosts("SKIP_HOSTS")
	if len(got) != 2 {
		t.Fatalf("hosts = %v, want 2 entries", got)
	}
	for _, host := range []string{"example.com", "www.example.com"} {
		if _, ok := got[host]; !ok {
			t.Errorf("missing %q in %v", host, got)
		}
	}
}

func TestMetricsExposeDecisionAndCacheSource(t *testing.T) {
	metrics := newServiceMetrics()
	cache := &fakeCache{
		values: map[string]string{
			"abuseipdb:203.0.113.60": `{"data":{"abuseConfidenceScore":10,"totalReports":1}}`,
		},
	}
	handler := &checker{
		threshold: 25,
		maxAge:    90,
		cacheTTL:  time.Hour,
		cache:     cache,
		query: func(context.Context, string, string, int) (abuseResp, error) {
			t.Fatal("query called for cache hit")
			return abuseResp{}, nil
		},
		logger:  newLoggerWithWriter(levelError, logFormatText, io.Discard),
		metrics: metrics,
	}
	req := httptest.NewRequest(http.MethodGet, "http://auth/check", nil)
	req.Header.Set("X-Real-IP", "203.0.113.60")
	handler.ServeHTTP(httptest.NewRecorder(), req)

	metricsRecorder := httptest.NewRecorder()
	metricsMux(metrics).ServeHTTP(metricsRecorder, httptest.NewRequest(http.MethodGet, "http://metrics/metrics", nil))
	body := metricsRecorder.Body.String()
	for _, metric := range []string{
		`goipabuse_decisions_total{decision="allowed",source="cache"} 1`,
		`goipabuse_cache_operations_total{operation="read",result="hit"} 1`,
		`goipabuse_score_count 1`,
	} {
		if !strings.Contains(body, metric) {
			t.Errorf("metrics output missing %q", metric)
		}
	}
}

func TestJSONLoggerSerializesErrorsAndFormats(t *testing.T) {
	var output bytes.Buffer
	logger := newLoggerWithWriter(levelInfo, logFormatJSON, &output)
	logger.Event(levelInfo, "test_event",
		field("error", errors.New("test failure")),
		field("log_level", levelWarn),
		field("log_format", logFormatJSON),
	)

	var entry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(output.Bytes()), &entry); err != nil {
		t.Fatalf("decode JSON log: %v", err)
	}
	if entry["error"] != "test failure" {
		t.Fatalf("error = %#v", entry["error"])
	}
	if entry["log_level"] != "WARN" {
		t.Fatalf("log_level = %#v", entry["log_level"])
	}
	if entry["log_format"] != "json" {
		t.Fatalf("log_format = %#v", entry["log_format"])
	}
}

func TestCheckerFailOpenAllowsOnlyWhenNoDecisionExists(t *testing.T) {
	cache := &fakeCache{values: map[string]string{
		"abuseipdb:203.0.113.9": `{"data":{"abuseConfidenceScore":100,"totalReports":50}}`,
	}}
	outage := func(context.Context, string, string, int) (abuseResp, error) {
		return abuseResp{}, &providerUnavailable{until: time.Now().Add(time.Minute), reason: "transport"}
	}
	for _, tc := range []struct {
		name       string
		failOpen   bool
		target     string
		ip         string
		wantCode   int
		wantSource string
	}{
		{"closed by default", false, "/check", "198.51.100.1", http.StatusServiceUnavailable, "api"},
		{"open from env", true, "/check", "198.51.100.1", http.StatusOK, "fail_open"},
		{"open from query", false, "/check?fail_open=true", "198.51.100.1", http.StatusOK, "fail_open"},
		{"query closes env default", true, "/check?fail_open=false", "198.51.100.1", http.StatusServiceUnavailable, "api"},
		{"cached block still applies", true, "/check", "203.0.113.9", http.StatusForbidden, "cache"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			handler := &checker{
				threshold: 25,
				failOpen:  tc.failOpen,
				cacheTTL:  time.Hour,
				cache:     cache,
				query:     outage,
				logger:    newLoggerWithWriter(levelInfo, logFormatJSON, &logs),
				metrics:   newServiceMetrics(),
			}
			req := httptest.NewRequest(http.MethodGet, "http://auth"+tc.target, nil)
			req.Header.Set("X-Real-IP", tc.ip)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			if got := rec.Header().Get(headerAbuseSource); got != tc.wantSource {
				t.Fatalf("source = %q, want %q", got, tc.wantSource)
			}
			if tc.wantSource == "fail_open" && !strings.Contains(logs.String(), "provider unavailable: transport") {
				t.Fatalf("fail-open log lacks the provider error: %s", logs.String())
			}
			if _, cached := cache.values["abuseipdb:"+tc.ip]; cached && tc.ip != "203.0.113.9" {
				t.Fatal("fail-open decision was cached")
			}
		})
	}
}

func TestCheckerThresholdOverrideFromQuery(t *testing.T) {
	cache := &fakeCache{values: map[string]string{
		"abuseipdb:203.0.113.50": `{"data":{"abuseConfidenceScore":42,"totalReports":9}}`,
	}}
	for _, tc := range []struct {
		target   string
		wantCode int
	}{
		{"/check", http.StatusForbidden},
		{"/check?threshold=75", http.StatusOK},
		{"/check?threshold=10", http.StatusForbidden},
		{"/check?threshold=101", http.StatusOK},
		{"/check?threshold=bogus", http.StatusForbidden},
		{"/check?threshold=-1", http.StatusForbidden},
	} {
		t.Run(tc.target, func(t *testing.T) {
			var logs bytes.Buffer
			handler := &checker{
				threshold: 25,
				cacheTTL:  time.Hour,
				cache:     cache,
				logger:    newLoggerWithWriter(levelInfo, logFormatJSON, &logs),
			}
			req := httptest.NewRequest(http.MethodGet, "http://auth"+tc.target, nil)
			req.Header.Set("X-Real-IP", "203.0.113.50")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			if strings.Contains(tc.target, "bogus") || strings.Contains(tc.target, "-1") {
				if !strings.Contains(logs.String(), "invalid_policy_override") {
					t.Fatalf("invalid override not logged: %s", logs.String())
				}
			}
		})
	}
}

func TestPositiveSecondsDefault(t *testing.T) {
	t.Setenv("ABUSEIPDB_TIMEOUT_SECONDS", "")
	if got := positiveSeconds("ABUSEIPDB_TIMEOUT_SECONDS", 10*time.Second); got != 10*time.Second {
		t.Fatalf("default = %s", got)
	}
	t.Setenv("ABUSEIPDB_TIMEOUT_SECONDS", " 7 ")
	if got := positiveSeconds("ABUSEIPDB_TIMEOUT_SECONDS", 10*time.Second); got != 7*time.Second {
		t.Fatalf("parsed = %s", got)
	}
}

func TestPositiveSecondsAcceptsFractions(t *testing.T) {
	t.Setenv("ABUSEIPDB_TIMEOUT_SECONDS", "2.5")
	if got := positiveSeconds("ABUSEIPDB_TIMEOUT_SECONDS", time.Second); got != 2500*time.Millisecond {
		t.Fatalf("parsed = %s", got)
	}
}

// TestInvalidSettingsExit runs each bad setting in a child process, because the
// service exits rather than starting with a value it did not ask for.
func TestInvalidSettingsExit(t *testing.T) {
	if name := os.Getenv("GOIPABUSE_SETTING_UNDER_TEST"); name != "" {
		switch name {
		case "FAIL_OPEN":
			env.GetBool(name, false)
		case "ABUSE_SCORE_THRESHOLD":
			intInRange(name, 25, 0, 101)
		case "ABUSEIPDB_MAX_CONCURRENT":
			intInRange(name, 4, 1, 64)
		case "SKIP_HOSTS":
			mustParseHosts(name)
		default:
			positiveSeconds(name, time.Second)
		}
		os.Exit(0)
	}
	for name, value := range map[string]string{
		"FAIL_OPEN":                 "yes please",
		"ABUSE_SCORE_THRESHOLD":     "75%",
		"ABUSEIPDB_MAX_CONCURRENT":  "0",
		"ABUSEIPDB_TIMEOUT_SECONDS": "-1",
		"SKIP_HOSTS":                "*.example.com",
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestInvalidSettingsExit$")
		cmd.Env = append(os.Environ(), "GOIPABUSE_SETTING_UNDER_TEST="+name, name+"="+value)
		if err := cmd.Run(); err == nil {
			t.Errorf("%s=%q was accepted", name, value)
		}
	}
}

func TestLookupContinuesAfterCallerHangsUp(t *testing.T) {
	cache := &fakeCache{values: make(map[string]string)}
	var group singleflight.Group
	finished := make(chan struct{})
	query := func(ctx context.Context, _, _ string, _ int) (abuseResp, error) {
		defer close(finished)
		time.Sleep(100 * time.Millisecond)
		if err := ctx.Err(); err != nil {
			return abuseResp{}, err
		}
		return abuseResponse(90, 12), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := lookupAbuseData(ctx, cache, &group, query, logger{level: levelError}, nil, "key", "203.0.113.30", 90, time.Hour)
	if !errors.Is(err, errAbuseLookup) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if waited := time.Since(started); waited > 80*time.Millisecond {
		t.Fatalf("caller waited %s for a lookup it gave up on", waited)
	}
	<-finished
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := cache.Get(context.Background(), "abuseipdb:203.0.113.30"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("finished lookup was not cached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
