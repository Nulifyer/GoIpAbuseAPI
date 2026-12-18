package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	headerAbuseDecision = "X-Abuse-Decision"
	headerAbuseReports  = "X-Abuse-Reports"
	headerAbuseScore    = "X-Abuse-Score"
	headerAbuseSource   = "X-Abuse-Source"
)

type requestMetadata struct {
	clientIP string
	host     string
	method   string
	path     string
}

type checker struct {
	apiKey    string
	threshold int
	// failOpen allows requests when no reputation decision is available
	// because AbuseIPDB or the cache failed. Cached decisions still apply.
	failOpen  bool
	maxAge    int
	cacheTTL  time.Duration
	skipCIDRs []*net.IPNet
	// skipHosts are lowercase hostnames whose requests are allowed without a
	// lookup. Traefik routes on the same Host header it forwards, so a client
	// that claims one of these hosts reaches only that host's router.
	skipHosts map[string]struct{}
	cache     cacheStore
	query     abuseQueryFunc
	logger    logger
	metrics   *serviceMetrics
	group     singleflight.Group
}

func (c *checker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	requestDone := c.metrics.requestStarted()
	defer requestDone()

	metadata := metadataFromRequest(r)
	c.logger.Event(levelTrace, "auth_request", requestLogFields(metadata)...)
	policy := c.policyForRequest(r)

	if metadata.clientIP == "" {
		c.recordError(w, metadata, lookupSourceRequest, "missing client IP", http.StatusBadRequest, time.Since(started))
		return
	}

	ip := net.ParseIP(metadata.clientIP)
	if ip == nil {
		c.recordError(w, metadata, lookupSourceRequest, "invalid client IP", http.StatusBadRequest, time.Since(started))
		return
	}

	if ipInCIDRs(ip, c.skipCIDRs) {
		c.allowWithoutLookup(w, metadata, lookupSourceCIDR, policy, started)
		return
	}
	if _, ok := c.skipHosts[strings.TrimSuffix(metadata.host, ".")]; ok {
		c.allowWithoutLookup(w, metadata, lookupSourceHost, policy, started)
		return
	}

	lookup, err := lookupAbuseData(
		r.Context(), c.cache, &c.group, c.query, c.logger, c.metrics,
		c.apiKey, metadata.clientIP, c.maxAge, c.cacheTTL,
	)
	if err != nil {
		source, message := lookupSourceService, "Internal error"
		switch {
		case errors.Is(err, errCacheLookup):
			source, message = lookupSourceCache, "Cache error"
		case errors.Is(err, errAbuseLookup):
			source, message = lookupSourceAPI, "AbuseIPDB error"
		}
		if policy.failOpen {
			duration := time.Since(started)
			w.Header().Set(headerAbuseDecision, "allowed")
			w.Header().Set(headerAbuseSource, string(lookupSourceFailOpen))
			c.metrics.recordDecision("allowed", lookupSourceFailOpen, nil, duration)
			fields := append(requestLogFields(metadata),
				field("decision", "allowed"),
				field("source", lookupSourceFailOpen),
				field("status", http.StatusOK),
				field("duration_ms", durationMilliseconds(duration)),
				field("error", err.Error()),
			)
			c.logger.Event(levelWarn, "auth_decision", fields...)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		status := http.StatusBadGateway
		var unavailable *providerUnavailable
		if errors.As(err, &unavailable) {
			status = http.StatusServiceUnavailable
			seconds := max(1, int(time.Until(unavailable.until).Seconds()+0.999))
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			message = "Reputation unavailable; no cached decision"
		}
		c.recordError(w, metadata, source, err.Error(), status, time.Since(started))
		http.Error(w, message, status)
		return
	}

	score := lookup.response.Data.AbuseConfidenceScore
	reports := lookup.response.Data.TotalReports
	decision := "allowed"
	status := http.StatusOK
	level := levelInfo
	if isBlocked(score, policy.threshold) {
		decision = "blocked"
		status = http.StatusForbidden
		level = levelWarn
	}

	setDecisionHeaders(w, decision, lookup.source, score, reports)
	duration := time.Since(started)
	c.metrics.recordDecision(decision, lookup.source, &score, duration)
	c.logDecision(level, metadata, decision, lookup.source, score, reports, policy.threshold, status, duration)
	if status == http.StatusForbidden {
		http.Error(w, fmt.Sprintf("Blocked (score=%d, reports=%d)", score, reports), status)
		return
	}

	w.WriteHeader(status)
	_, _ = w.Write([]byte("OK"))
}

// allowWithoutLookup allows a request that a bypass rule exempts from the check.
func (c *checker) allowWithoutLookup(w http.ResponseWriter, metadata requestMetadata, source lookupSource, policy requestPolicy, started time.Time) {
	score, reports := 0, 0
	duration := time.Since(started)
	setDecisionHeaders(w, "allowed", source, score, reports)
	c.metrics.recordDecision("allowed", source, &score, duration)
	c.logDecision(levelInfo, metadata, "allowed", source, score, reports, policy.threshold, http.StatusOK, duration)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK"))
}

// requestPolicy is the blocking policy for one request. A ForwardAuth middleware
// can override the service defaults in the query string of its address, for
// example http://abuseipdb-auth:8080/check?threshold=75&fail_open=true, so each
// Traefik router can use its own policy.
type requestPolicy struct {
	threshold int
	failOpen  bool
}

func (c *checker) policyForRequest(r *http.Request) requestPolicy {
	policy := requestPolicy{threshold: c.threshold, failOpen: c.failOpen}
	query := r.URL.Query()
	if raw := query.Get("threshold"); raw != "" {
		if threshold, err := strconv.Atoi(raw); err == nil && threshold >= 0 && threshold <= 101 {
			policy.threshold = threshold
		} else {
			c.logger.Event(levelWarn, "invalid_policy_override", field("parameter", "threshold"), field("value", sanitizeLogText(raw, 32)))
		}
	}
	if raw := query.Get("fail_open"); raw != "" {
		if failOpen, err := strconv.ParseBool(raw); err == nil {
			policy.failOpen = failOpen
		} else {
			c.logger.Event(levelWarn, "invalid_policy_override", field("parameter", "fail_open"), field("value", sanitizeLogText(raw, 32)))
		}
	}
	return policy
}

func (c *checker) recordError(w http.ResponseWriter, metadata requestMetadata, source lookupSource, message string, status int, duration time.Duration) {
	w.Header().Set(headerAbuseDecision, "error")
	w.Header().Set(headerAbuseSource, string(source))
	c.metrics.recordDecision("error", source, nil, duration)
	fields := append(requestLogFields(metadata),
		field("decision", "error"),
		field("source", source),
		field("status", status),
		field("duration_ms", durationMilliseconds(duration)),
		field("error", message),
	)
	c.logger.Event(levelError, "auth_decision", fields...)
	if source == lookupSourceRequest {
		http.Error(w, message, status)
	}
}

func (c *checker) logDecision(level logLevel, metadata requestMetadata, decision string, source lookupSource, score, reports, threshold, status int, duration time.Duration) {
	fields := append(requestLogFields(metadata),
		field("decision", decision),
		field("source", source),
		field("score", score),
		field("reports", reports),
		field("threshold", threshold),
		field("status", status),
		field("duration_ms", durationMilliseconds(duration)),
	)
	c.logger.Event(level, "auth_decision", fields...)
}

func durationMilliseconds(duration time.Duration) float64 {
	return float64(duration.Microseconds()) / 1000
}

func requestLogFields(metadata requestMetadata) []logField {
	return []logField{
		field("client_ip", metadata.clientIP),
		field("host", metadata.host),
		field("method", metadata.method),
		field("path", metadata.path),
	}
}

func setDecisionHeaders(w http.ResponseWriter, decision string, source lookupSource, score, reports int) {
	w.Header().Set(headerAbuseDecision, decision)
	w.Header().Set(headerAbuseSource, string(source))
	w.Header().Set(headerAbuseScore, strconv.Itoa(score))
	w.Header().Set(headerAbuseReports, strconv.Itoa(reports))
}

func metadataFromRequest(r *http.Request) requestMetadata {
	method := strings.TrimSpace(r.Header.Get("X-Forwarded-Method"))
	if method == "" {
		method = r.Method
	}

	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	if first, _, found := strings.Cut(host, ","); found {
		host = first
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}

	requestURI := strings.TrimSpace(r.Header.Get("X-Forwarded-Uri"))
	if requestURI == "" {
		requestURI = r.URL.RequestURI()
	}

	return requestMetadata{
		clientIP: clientIP(r),
		host:     sanitizeLogText(host, 255),
		method:   sanitizeLogText(strings.ToUpper(method), 32),
		path:     sanitizedRequestPath(requestURI),
	}
}

func sanitizedRequestPath(requestURI string) string {
	if parsed, err := url.ParseRequestURI(requestURI); err == nil {
		path := parsed.EscapedPath()
		if path == "" {
			path = "/"
		}
		return sanitizeLogText(path, 2048)
	}

	path, _, _ := strings.Cut(requestURI, "?")
	path, _, _ = strings.Cut(path, "#")
	if path == "" {
		path = "/"
	}
	return sanitizeLogText(path, 2048)
}

func sanitizeLogText(value string, maxLength int) string {
	value = strings.ToValidUTF8(value, "�")
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	if len(value) > maxLength {
		value = strings.ToValidUTF8(value[:maxLength], "�")
	}
	return value
}
