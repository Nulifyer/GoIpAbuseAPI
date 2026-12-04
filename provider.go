package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// providerClient owns the provider quota and recovery policy for this process.
// Up to maxConcurrent fresh lookups run at once. While the remaining quota is
// unknown or low, fewer run, so fresh IPs cannot race for the last quota slots.
// Reputation cache hits never reach the provider client.
type providerClient struct {
	client   *http.Client
	endpoint string
	now      func() time.Time
	metrics  *serviceMetrics
	cache    cacheStore

	// mu guards everything below it.
	mu       sync.Mutex
	state    providerState
	loaded   bool
	inflight int
	// wake is closed and replaced whenever a slot frees up or the state changes.
	wake chan struct{}

	// maxConcurrent is the most lookups in flight when the quota allows it.
	maxConcurrent int
	// queueWait bounds how long a fresh lookup waits for a free slot.
	queueWait time.Duration
	// errorCooldown pauses fresh lookups after a transient failure: a transport
	// error or timeout, a 5xx, or a malformed response.
	errorCooldown time.Duration
	// slowLookup is the duration above which a lookup is logged with the time
	// each step took (DNS, connect, TLS, AbuseIPDB's answer). Failures always are.
	slowLookup time.Duration
	logger     logger
}

const (
	// Comfortably above the 3 s retry stalls some networks add to DNS or
	// connection setup; a healthy lookup takes 150–250 ms.
	defaultProviderTimeout       = 5 * time.Second
	defaultProviderSlowLookup    = time.Second
	defaultProviderErrorCooldown = 5 * time.Second
	defaultProviderConcurrency   = 4
)

type providerState struct {
	Remaining int    `json:"remaining"`
	Reset     int64  `json:"reset"`
	Resume    int64  `json:"resume"`
	Reason    string `json:"reason"`
}
type providerUnavailable struct {
	until      time.Time
	reason     string
	suppressed bool
	// cause is the underlying error, when there is one, so logs say why.
	cause error
}

func (e *providerUnavailable) Error() string {
	if e.cause != nil {
		return "provider unavailable: " + e.reason + ": " + e.cause.Error()
	}
	return "provider unavailable: " + e.reason
}

func newProviderClient(client *http.Client, endpoint string, metrics *serviceMetrics, cache cacheStore) *providerClient {
	return &providerClient{
		client:        client,
		endpoint:      endpoint,
		now:           time.Now,
		metrics:       metrics,
		cache:         cache,
		state:         providerState{Remaining: -1},
		wake:          make(chan struct{}),
		maxConcurrent: defaultProviderConcurrency,
		queueWait:     defaultProviderTimeout,
		errorCooldown: defaultProviderErrorCooldown,
		slowLookup:    defaultProviderSlowLookup,
		logger:        logger{level: levelError + 1},
	}
}

// lookupTrace records when each step of one AbuseIPDB request happened.
// Callbacks can run on other goroutines (parallel dials), hence the mutex.
type lookupTrace struct {
	mu                       sync.Mutex
	start                    time.Time
	dnsStart, dnsDone        time.Time
	connectStart, connectEnd time.Time
	tlsStart, tlsDone        time.Time
	wrote, firstByte         time.Time
	reused                   bool
	remote                   string
}

func newLookupTrace(start time.Time) (*lookupTrace, *httptrace.ClientTrace) {
	t := &lookupTrace{start: start}
	set := func(field *time.Time) {
		t.mu.Lock()
		if field.IsZero() {
			*field = time.Now()
		}
		t.mu.Unlock()
	}
	return t, &httptrace.ClientTrace{
		DNSStart:     func(httptrace.DNSStartInfo) { set(&t.dnsStart) },
		DNSDone:      func(httptrace.DNSDoneInfo) { set(&t.dnsDone) },
		ConnectStart: func(string, string) { set(&t.connectStart) },
		ConnectDone: func(_, addr string, err error) {
			if err == nil {
				set(&t.connectEnd)
			}
		},
		TLSHandshakeStart: func() { set(&t.tlsStart) },
		TLSHandshakeDone:  func(_ tls.ConnectionState, _ error) { set(&t.tlsDone) },
		GotConn: func(info httptrace.GotConnInfo) {
			t.mu.Lock()
			t.reused = info.Reused
			if info.Conn != nil {
				t.remote = info.Conn.RemoteAddr().String()
			}
			t.mu.Unlock()
		},
		WroteRequest:         func(httptrace.WroteRequestInfo) { set(&t.wrote) },
		GotFirstResponseByte: func() { set(&t.firstByte) },
	}
}

// fields reports each step in milliseconds. A step that started but never
// finished runs to `end`, so a hang shows up in the step that hung.
func (t *lookupTrace) fields(end time.Time) []logField {
	t.mu.Lock()
	defer t.mu.Unlock()
	step := func(name string, from, to time.Time) []logField {
		if from.IsZero() {
			return nil
		}
		if to.IsZero() {
			to = end
		}
		return []logField{field(name, durationMilliseconds(to.Sub(from)))}
	}
	out := []logField{field("total_ms", durationMilliseconds(end.Sub(t.start))), field("reused_conn", t.reused)}
	if t.remote != "" {
		out = append(out, field("remote", t.remote))
	}
	out = append(out, step("dns_ms", t.dnsStart, t.dnsDone)...)
	out = append(out, step("connect_ms", t.connectStart, t.connectEnd)...)
	out = append(out, step("tls_ms", t.tlsStart, t.tlsDone)...)
	out = append(out, step("server_ms", t.wrote, t.firstByte)...)
	return out
}

// publish copies the state to the metrics. Callers hold mu.
func (c *providerClient) publish() {
	if c.metrics == nil {
		return
	}
	c.metrics.quotaRemaining.Set(float64(c.state.Remaining))
	c.metrics.quotaReset.Set(float64(c.state.Reset))
	c.metrics.providerResume.Set(float64(c.state.Resume))
}

// persist saves the state so a restart keeps quota and cooldowns. Callers hold mu.
func (c *providerClient) persist(ctx context.Context) {
	c.publish()
	if c.cache == nil {
		return
	}
	ttl := time.Unix(max(c.state.Reset, c.state.Resume), 0).Sub(c.now())
	if ttl <= 0 {
		return
	}
	raw, _ := json.Marshal(c.state)
	if err := c.cache.Set(ctx, "abuseipdb:provider_state", string(raw), ttl); err != nil {
		c.metrics.recordCache("provider_write", "error")
	}
}

// signal wakes every lookup waiting for a slot. Callers hold mu.
func (c *providerClient) signal() {
	close(c.wake)
	c.wake = make(chan struct{})
}

// allowed is how many lookups may be in flight. Callers hold mu.
func (c *providerClient) allowed() int {
	if c.state.Remaining < 0 {
		return 1 // unknown quota: one lookup learns it
	}
	return max(1, min(c.maxConcurrent, c.state.Remaining))
}

// acquire waits for a lookup slot. It returns a suppressed providerUnavailable
// during a cooldown, or "busy" when no slot frees up within queueWait.
func (c *providerClient) acquire(ctx context.Context) error {
	queueCtx, cancel := context.WithTimeout(ctx, c.queueWait)
	defer cancel()
	for {
		c.mu.Lock()
		if !c.loaded {
			if c.cache != nil {
				if raw, err := c.cache.Get(ctx, "abuseipdb:provider_state"); err == nil {
					var s providerState
					if json.Unmarshal([]byte(raw), &s) == nil {
						c.state = s
					}
				}
			}
			c.loaded = true
		}
		now := c.now()
		if c.state.Resume > now.Unix() {
			if c.metrics != nil {
				c.metrics.suppressedCalls.Inc()
			}
			c.publish()
			err := &providerUnavailable{time.Unix(c.state.Resume, 0), c.state.Reason, true, nil}
			c.mu.Unlock()
			return err
		}
		if c.state.Reset <= now.Unix() && c.state.Reset != 0 {
			c.state.Remaining = -1
			c.state.Reset = 0
		}
		if c.inflight < c.allowed() {
			c.inflight++
			c.state.Resume = 0
			c.state.Reason = ""
			c.publish()
			c.mu.Unlock()
			return nil
		}
		wake := c.wake
		c.mu.Unlock()
		select {
		case <-wake:
		case <-queueCtx.Done():
			unavailable := &providerUnavailable{c.now().Add(time.Second), "busy", true, nil}
			if err := ctx.Err(); err != nil {
				return errors.Join(err, unavailable)
			}
			if c.metrics != nil {
				c.metrics.suppressedCalls.Inc()
			}
			return unavailable
		}
	}
}

func (c *providerClient) release() {
	c.mu.Lock()
	c.inflight--
	c.signal()
	c.mu.Unlock()
}

func (c *providerClient) query(ctx context.Context, key, ip string, maxAge int) (abuseResp, error) {
	if err := c.acquire(ctx); err != nil {
		return abuseResp{}, err
	}
	defer c.release()
	if err := ctx.Err(); err != nil {
		return abuseResp{}, errors.Join(err, &providerUnavailable{c.now().Add(time.Second), "canceled", true, nil})
	}
	now := c.now()
	trace, clientTrace := newLookupTrace(time.Now())
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, clientTrace), http.MethodGet, c.endpoint, nil)
	if err != nil {
		return abuseResp{}, err
	}
	q := req.URL.Query()
	q.Set("ipAddress", ip)
	q.Set("maxAgeInDays", strconv.Itoa(maxAge))
	req.URL.RawQuery = q.Encode()
	req.Header.Set("Key", key)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if took := time.Since(trace.start); err != nil || took >= c.slowLookup {
		level, fields := levelWarn, append([]logField{field("client_ip", ip)}, trace.fields(time.Now())...)
		if err != nil {
			cause := err
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				cause = urlErr.Err // without the request URL
			}
			fields = append(fields, field("error", cause))
		} else {
			level = levelInfo
			fields = append(fields, field("status", resp.StatusCode))
		}
		c.logger.Event(level, "provider_lookup_slow", fields...)
	}
	if err != nil {
		// Caller cancellation is not evidence of a provider outage.
		if errors.Is(ctx.Err(), context.Canceled) {
			return abuseResp{}, ctx.Err()
		}
		// Keep the cause (DNS, connect, TLS or waiting for headers) without
		// the request URL, which repeats the client IP.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return abuseResp{}, c.pause(ctx, now.Add(c.errorCooldown), "transport", err)
	}
	defer resp.Body.Close()

	c.mu.Lock()
	remaining, validRemaining := nonnegativeHeader(resp.Header, "X-RateLimit-Remaining")
	if validRemaining {
		c.state.Remaining = int(remaining)
	}
	reset, validReset := nonnegativeHeader(resp.Header, "X-RateLimit-Reset")
	if validReset && reset > now.Unix() {
		c.state.Reset = reset
	}
	if resp.StatusCode == http.StatusTooManyRequests || validRemaining && remaining == 0 {
		until := now.Add(time.Hour)
		retry := retryTime(resp.Header.Get("Retry-After"), now)
		if c.state.Reset > now.Unix() {
			until = time.Unix(c.state.Reset, 0)
		}
		if retry.After(now) && (c.state.Reset <= now.Unix() || retry.After(until)) {
			until = retry
		}
		c.pauseLocked(ctx, until, "quota", nil)
		if resp.StatusCode == http.StatusTooManyRequests {
			c.mu.Unlock()
			return abuseResp{}, &providerUnavailable{until, "quota", false, nil}
		}
	}
	c.mu.Unlock()

	if resp.StatusCode != http.StatusOK {
		delay := c.errorCooldown
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			delay = 5 * time.Minute
		}
		until := now.Add(delay)
		if t := retryTime(resp.Header.Get("Retry-After"), now); t.After(until) {
			until = t
		}
		return abuseResp{}, c.pause(ctx, until, fmt.Sprintf("http_%d", resp.StatusCode), nil)
	}
	var wire struct {
		Data *struct {
			Score   *int `json:"abuseConfidenceScore"`
			Reports *int `json:"totalReports"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&wire); err != nil {
		return abuseResp{}, c.pause(ctx, now.Add(c.errorCooldown), "invalid_response", err)
	}
	if wire.Data == nil || wire.Data.Score == nil || wire.Data.Reports == nil || *wire.Data.Score < 0 || *wire.Data.Score > 100 || *wire.Data.Reports < 0 {
		return abuseResp{}, c.pause(ctx, now.Add(c.errorCooldown), "invalid_response", nil)
	}
	var out abuseResp
	out.Data.AbuseConfidenceScore = *wire.Data.Score
	out.Data.TotalReports = *wire.Data.Reports
	c.mu.Lock()
	c.persist(ctx)
	c.mu.Unlock()
	return out, nil
}

func (c *providerClient) pause(ctx context.Context, until time.Time, reason string, cause error) *providerUnavailable {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pauseLocked(ctx, until, reason, cause)
}

// pauseLocked starts or extends a cooldown. Callers hold mu.
func (c *providerClient) pauseLocked(ctx context.Context, until time.Time, reason string, cause error) *providerUnavailable {
	if until.Unix() > c.state.Resume {
		c.state.Resume = until.Unix()
		c.state.Reason = reason
	}
	c.persist(ctx)
	c.signal()
	return &providerUnavailable{time.Unix(c.state.Resume, 0), c.state.Reason, false, cause}
}

func nonnegativeHeader(h http.Header, name string) (int64, bool) {
	s := h.Get(name)
	v, e := strconv.ParseInt(s, 10, 64)
	return v, s != "" && e == nil && v >= 0
}
func retryTime(value string, now time.Time) time.Time {
	if seconds, err := strconv.ParseInt(value, 10, 32); err == nil && seconds >= 0 {
		return now.Add(time.Duration(seconds) * time.Second)
	}
	t, _ := http.ParseTime(value)
	return t
}
