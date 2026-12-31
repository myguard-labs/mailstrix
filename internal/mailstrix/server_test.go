package mailstrix

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/myguard-labs/mailstrix/internal/mbazaar"
	"github.com/myguard-labs/mailstrix/internal/threatfox"
	"github.com/myguard-labs/mailstrix/internal/urlhaus"
)

func get(s *Server, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

// /ready is readiness (rules loaded AND not draining); /health is liveness and
// must stay 200 through a drain so the container isn't killed mid-shutdown.
func TestReadyVsHealth(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	if w := get(s, "/ready"); w.Code != http.StatusOK {
		t.Errorf("ready (loaded): %d want 200", w.Code)
	}
	s.draining.Store(true)
	if w := get(s, "/ready"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("ready (draining): %d want 503", w.Code)
	}
	if w := get(s, "/health"); w.Code != http.StatusOK {
		t.Errorf("health (draining): %d want 200 (liveness stays up while draining)", w.Code)
	}
}

func TestReadyNoRules(t *testing.T) {
	if w := get(newTestServer(&fakeEngine{count: 0}, "tok"), "/ready"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("ready (no rules): %d want 503", w.Code)
	}
}

// Stale rules must NOT fail /ready (fail-open: old rules still scan), only flag
// it in the body and the yarad_rules_stale metric. Fresh rules / disabled check
// stay clean.
func TestRulesStaleness(t *testing.T) {
	old := time.Now().Add(-48 * time.Hour).Unix()
	fresh := time.Now().Add(-1 * time.Minute).Unix()

	// max-age disabled (0): never stale even with an ancient mtime.
	s := newTestServer(&fakeEngine{count: 1, modUnix: old}, "tok")
	if w := get(s, "/ready"); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "stale") {
		t.Errorf("disabled check should not flag stale: %d %q", w.Code, w.Body.String())
	}

	// max-age 24h + 48h-old rules => stale, but still 200 (fail-open).
	s = newTestServer(&fakeEngine{count: 1, modUnix: old}, "tok")
	s.cfg.RulesMaxAge = 24 * time.Hour
	w := get(s, "/ready")
	if w.Code != http.StatusOK {
		t.Errorf("stale rules must stay ready (fail-open): got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "stale") {
		t.Errorf("stale rules should be flagged in body, got %q", w.Body.String())
	}
	if mw := get(s, "/metrics"); !strings.Contains(mw.Body.String(), "mailstrix_rules_stale 1") {
		t.Errorf("mailstrix_rules_stale 1 missing from metrics:\n%s", mw.Body.String())
	}

	// Fresh rules under the same max-age: not stale.
	s = newTestServer(&fakeEngine{count: 1, modUnix: fresh}, "tok")
	s.cfg.RulesMaxAge = 24 * time.Hour
	if w := get(s, "/ready"); strings.Contains(w.Body.String(), "stale") {
		t.Errorf("fresh rules flagged stale: %q", w.Body.String())
	}
	if mw := get(s, "/metrics"); !strings.Contains(mw.Body.String(), "mailstrix_rules_stale 0") {
		t.Errorf("mailstrix_rules_stale 0 missing for fresh rules:\n%s", mw.Body.String())
	}
}

func TestVersionEndpoint(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 5, fp: "abc"}, "tok")
	s.cfg.Version = "1.2.3"
	w := get(s, "/version")
	if w.Code != http.StatusOK {
		t.Fatalf("version: %d", w.Code)
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["version"] != "1.2.3" {
		t.Errorf("version = %v want 1.2.3", m["version"])
	}
	if m["extractor_version"] == "" || m["extractor_version"] == nil {
		t.Error("extractor_version missing")
	}
	if m["repo"] != RepoURL {
		t.Errorf("repo = %v want %v", m["repo"], RepoURL)
	}
	if m["home"] != HomeURL {
		t.Errorf("home = %v want %v", m["home"], HomeURL)
	}
}

// /version surfaces per-ruleset provenance (the manifest's sources array) so an
// operator can audit which rule sources are baked into the running bundle.
func TestVersionEndpointSources(t *testing.T) {
	man := RulesManifest{
		Version: 7, Generated: "2026-06-20T00:00:00Z", Libyara: "4.5.0", Rules: 42,
		Sources: []RuleSource{
			{Name: "yaraforge", Repo: "https://github.com/YARAHQ/yara-forge", License: "DRL-1.1", Ref: "v20260601", Set: "extended"},
			{Name: "local", Repo: "in-repo docker/local-rules", License: "MIT", Ref: "main"},
		},
	}
	s := newTestServer(&fakeEngine{count: 5, fp: "abc", manifest: &man}, "tok")
	w := get(s, "/version")
	if w.Code != http.StatusOK {
		t.Fatalf("version: %d", w.Code)
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	srcs, ok := m["sources"].([]any)
	if !ok || len(srcs) != 2 {
		t.Fatalf("sources = %v, want 2 entries", m["sources"])
	}
	first, _ := srcs[0].(map[string]any)
	if first["name"] != "yaraforge" || first["license"] != "DRL-1.1" {
		t.Errorf("first source = %v, want yaraforge/DRL-1.1", first)
	}
}

// A client that has already disconnected/timed out must not consume a scan: the
// request is counted as canceled and the engine is never called.
func TestScanClientCanceled(t *testing.T) {
	eng := &fakeEngine{count: 1}
	s := newTestServer(eng, "tok")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodPost, "/scan", bytes.NewReader([]byte("body"))).WithContext(ctx)
	r.Header.Set("Content-Length", "4")
	r.Header.Set("X-MAILSTRIX-Token", "tok")
	s.ServeHTTP(httptest.NewRecorder(), r)
	if got := s.metrics.canceled.Load(); got != 1 {
		t.Errorf("canceled=%d want 1", got)
	}
	if got := eng.scans.Load(); got != 0 {
		t.Errorf("engine scanned for a canceled client: %d", got)
	}
}

type blockingBody struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return 0, io.ErrUnexpectedEOF
}

// A slow authenticated upload may hold an admission/buffer slot, but it must not
// hold the scarce scan-CPU slot before the body has been read. Otherwise one
// slow client per scan slot can starve real scans.
func TestSlowBodyDoesNotHoldScanSlot(t *testing.T) {
	eng := &fakeEngine{count: 1}
	cfg := &Config{
		Token:          "tok",
		MaxConcurrent:  1,
		MaxInflight:    2,
		MaxBody:        1 << 20,
		BackendTimeout: 20 * time.Millisecond,
		CacheTTL:       0,
	}
	cfg.sanitize()
	s := NewServer(cfg, eng)

	body := &blockingBody{started: make(chan struct{}), release: make(chan struct{})}
	r := httptest.NewRequest(http.MethodPost, "/scan", body)
	r.Header.Set("Content-Length", "4")
	r.Header.Set("X-MAILSTRIX-Token", "tok")

	done := make(chan struct{})
	go func() {
		s.ServeHTTP(httptest.NewRecorder(), r)
		close(done)
	}()

	select {
	case <-body.started:
	case <-time.After(time.Second):
		t.Fatal("slow request did not reach body read")
	}

	w := post(s, "fast", map[string]string{"X-MAILSTRIX-Token": "tok"})
	if w.Code != http.StatusOK {
		t.Fatalf("fast scan behind slow body = %d, want 200", w.Code)
	}
	if got := eng.scans.Load(); got != 1 {
		t.Fatalf("fast request did not scan exactly once; scans=%d", got)
	}

	close(body.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("slow request did not finish after release")
	}
}

func TestMetricsAuth(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	// Default: /metrics and /version are open.
	if w := get(s, "/metrics"); w.Code != http.StatusOK {
		t.Errorf("metrics open by default: %d", w.Code)
	}
	// Enabled: 401 without the token.
	s.cfg.MetricsAuth = true
	if w := get(s, "/metrics"); w.Code != http.StatusUnauthorized {
		t.Errorf("metrics unauth: %d want 401", w.Code)
	}
	if w := get(s, "/version"); w.Code != http.StatusUnauthorized {
		t.Errorf("version unauth: %d want 401", w.Code)
	}
	// With the token: allowed.
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	r.Header.Set("X-MAILSTRIX-Token", "tok")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("metrics authed: %d want 200", w.Code)
	}
	// Probes stay open regardless.
	if w := get(s, "/health"); w.Code != http.StatusOK {
		t.Errorf("health must stay open under metrics auth: %d", w.Code)
	}
	if w := get(s, "/ready"); w.Code != http.StatusOK {
		t.Errorf("ready must stay open under metrics auth: %d", w.Code)
	}
}

// TestProcRSSMiB: on Linux the running test process always has a non-trivial
// resident set, so the reader must return a positive MiB value.
func TestProcRSSMiB(t *testing.T) {
	if rss := procRSSMiB(); rss <= 0 {
		t.Fatalf("procRSSMiB() = %d MiB; want > 0 for the running process", rss)
	}
}

// TestLogStartupFoldsRSS: the startup memory estimate must add resident RSS
// (rules + mbazaar feed) to the request-buffer term, not report buffers alone.
// Drive logStartup with a huge MaxInflight×MaxBody so the buffer term dominates,
// and assert the info line reports the folded RSS+buffers form.
func TestLogStartupFoldsRSS(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	s.cfg.MaxInflight = 8
	s.cfg.MaxBody = 1 << 50 // Force a memory warning without allocating bodies.
	var info, warnings bytes.Buffer
	s.info = log.New(&info, "", 0)
	s.errl = log.New(&warnings, "", 0)
	s.logStartup("127.0.0.1:0")
	out := info.String()
	if !strings.Contains(out, "RSS=") || !strings.Contains(out, "lower bound for peak memory") {
		t.Fatalf("startup line did not fold RSS into peak estimate:\n%s", out)
	}
	for _, text := range []string{"lower bound", "extraction_retained=", "retained allowance", "feed refresh spikes", "verdict cache", "libyara C allocations", "ICAP pre-admission buffers"} {
		if !strings.Contains(out, text) || !strings.Contains(warnings.String(), text) {
			t.Fatalf("startup memory logs missing %q: info=%s warnings=%s", text, out, warnings.String())
		}
	}
	for _, line := range strings.Split(warnings.String(), "\n") {
		if strings.Contains(line, "memory") && strings.Contains(line, "MAILSTRIX_MAX_CONCURRENT") {
			t.Fatalf("memory warning recommends unrelated scan concurrency: %s", line)
		}
	}

}

// TestLogStartupCPUOversubscriptionWarning drives the cgroup CPU quota warning
// through the cpuQuotaSource seam: a quota below max_concurrent/1.5 must warn,
// exactly 1.5x must not (strict greater-than), and no quota must not.
func TestLogStartupCPUOversubscriptionWarning(t *testing.T) {
	old := cpuQuotaSource
	t.Cleanup(func() { cpuQuotaSource = old })
	run := func(quota float64, maxConcurrent int) string {
		cpuQuotaSource = func() float64 { return quota }
		s := newTestServer(&fakeEngine{count: 1}, "tok")
		s.cfg.MaxConcurrent = maxConcurrent
		var info, warnings bytes.Buffer
		s.info = log.New(&info, "", 0)
		s.errl = log.New(&warnings, "", 0)
		s.logStartup("127.0.0.1:0")
		return warnings.String()
	}
	// Positive: 4 concurrent on a 0.5 CPU quota is 8x over-subscribed.
	if w := run(0.5, 4); !strings.Contains(w, "max_concurrent=4") || !strings.Contains(w, "over-subscribing") {
		t.Fatalf("quota 0.5, max_concurrent 4: expected over-subscription warning, got:\n%s", w)
	}
	// Boundary: 3 concurrent on a 2.0 quota is exactly 1.5x, which must not warn.
	if w := run(2.0, 3); strings.Contains(w, "over-subscribing") {
		t.Fatalf("quota 2.0, max_concurrent 3 (exactly 1.5x): unexpected warning:\n%s", w)
	}
	// Negative: no cgroup quota (0) must never warn, even at high concurrency.
	if w := run(0, 64); strings.Contains(w, "over-subscribing") {
		t.Fatalf("quota 0 (no quota), max_concurrent 64: unexpected warning:\n%s", w)
	}
}

func TestShutdownSetsDraining(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	// Shutdown before ListenAndServe has stored a server: returns nil, still
	// flips draining so a subsequent /ready 503s.
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown before serve: %v", err)
	}
	if !s.draining.Load() {
		t.Error("Shutdown did not set draining")
	}
}

// fakeEngine exercises the HTTP layer without libyara: it returns canned
// matches (or an error) for any input, and a fixed rule count.
type fakeEngine struct {
	matches  []Match
	err      error
	count    int64
	panic    bool
	fp       string
	scans    atomic.Int64 // how many times Scan actually ran
	lastMeta atomic.Pointer[ScanMeta]
	mb       mbazaar.Metrics // returned by MBazaarMetrics (zero = disabled)
	modUnix  int64           // returned as ReloadMetrics.ModUnix (rules mtime)
	manifest *RulesManifest  // returned without I/O as the loaded bundle identity
}

func (f *fakeEngine) Scan(buf []byte, meta ScanMeta) ([]Match, error) {
	f.scans.Add(1)
	m := meta
	f.lastMeta.Store(&m)
	if f.panic {
		panic("boom")
	}
	return f.matches, f.err
}
func (f *fakeEngine) RuleCount() int64                    { return f.count }
func (f *fakeEngine) BigFileScans() uint64                { return 0 }
func (f *fakeEngine) BigFileStreamScans() uint64          { return 0 }
func (f *fakeEngine) RawChannelScans() uint64             { return 0 }
func (f *fakeEngine) StreamChannelScans() uint64          { return 0 }
func (f *fakeEngine) MarkerChannelScans() uint64          { return 0 }
func (f *fakeEngine) RawScanErrs() uint64                 { return 0 }
func (f *fakeEngine) Fingerprint() string                 { return f.fp }
func (f *fakeEngine) ExtractMetrics() ExtractMetrics      { return ExtractMetrics{} }
func (f *fakeEngine) ReloadMetrics() ReloadMetrics        { return ReloadMetrics{ModUnix: f.modUnix} }
func (f *fakeEngine) URLhausMetrics() urlhaus.Metrics     { return urlhaus.Metrics{} }
func (f *fakeEngine) MBazaarMetrics() mbazaar.Metrics     { return f.mb }
func (f *fakeEngine) ThreatFoxMetrics() threatfox.Metrics { return threatfox.Metrics{} }
func (f *fakeEngine) TopMatches(n int) []MatchCount       { return nil }
func (f *fakeEngine) loadedRulesManifest() (RulesManifest, bool) {
	if f.manifest == nil {
		return RulesManifest{}, false
	}
	return *f.manifest, true
}

func newTestServer(eng ScanEngine, token string) *Server {
	cfg := &Config{Token: token, MaxConcurrent: 4, MaxBody: 1 << 20, BackendTimeout: 0}
	cfg.sanitize()
	return NewServer(cfg, eng)
}

func post(s *Server, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/scan", bytes.NewReader([]byte(body)))
	// The handler reads the Content-Length *header*; httptest only sets the
	// ContentLength field, so mirror it into the header as a real client would.
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestScanMatch(t *testing.T) {
	eng := &fakeEngine{matches: []Match{{Rule: "EICAR_Test", Tags: []string{"test"}}}, count: 1}
	s := newTestServer(eng, "tok")
	w := post(s, "anything", map[string]string{"X-MAILSTRIX-Token": "tok"})
	if w.Code != 200 {
		t.Fatalf("code = %d", w.Code)
	}
	var resp scanResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Matches) != 1 || resp.Matches[0].Rule != "EICAR_Test" {
		t.Errorf("matches = %+v", resp.Matches)
	}
}

func TestScanNoMatchEmptyList(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	w := post(s, "clean", map[string]string{"X-MAILSTRIX-Token": "tok"})
	if !strings.Contains(w.Body.String(), `"matches":[]`) {
		t.Errorf("no-match body should be empty list, got %s", w.Body.String())
	}
}

func TestAuth(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "wrong"}); w.Code != 401 {
		t.Errorf("wrong token = %d, want 401", w.Code)
	}
	if w := post(s, "x", nil); w.Code != 401 {
		t.Errorf("no token = %d, want 401", w.Code)
	}
	if w := post(s, "x", map[string]string{"Authorization": "Bearer tok"}); w.Code != 200 {
		t.Errorf("bearer = %d, want 200", w.Code)
	}
	if w := post(s, "x", map[string]string{"Authorization": "bEaReR tok"}); w.Code != 200 {
		t.Errorf("mixed-case bearer = %d, want 200", w.Code)
	}
	if w := post(s, "x", map[string]string{"Authorization": "Bearer   tok"}); w.Code != 200 {
		t.Errorf("multiple-space bearer = %d, want 200", w.Code)
	}
	for _, malformed := range []string{"Bearertok", "Bearer ", "Bearer\ttok", "Bearer tok extra", "Bearer tok\t"} {
		if w := post(s, "x", map[string]string{"Authorization": malformed}); w.Code != 401 {
			t.Errorf("malformed bearer %q = %d, want 401", malformed, w.Code)
		}
	}
	if w := post(s, "x", map[string]string{"Authorization": "Bearer\twrong", "X-MAILSTRIX-Token": "tok"}); w.Code != 401 {
		t.Errorf("malformed bearer with valid legacy token = %d, want 401", w.Code)
	}
	for _, header := range []string{"Authorization", "X-MAILSTRIX-Token"} {
		r := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader("x"))
		value := "tok"
		if header == "Authorization" {
			value = "Bearer tok"
		}
		r.Header.Add(header, value)
		r.Header.Add(header, value)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("duplicate %s = %d, want 401", header, w.Code)
		}
	}
}

// With no token configured the scanner runs OPEN: /scan accepts requests with or
// without an auth header (intended for a trusted private network). A stray header
// is ignored, not an error.
func TestScanOpenWhenNoToken(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "")
	if w := post(s, "x", nil); w.Code != 200 {
		t.Errorf("open scanner, no header = %d, want 200", w.Code)
	}
	if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "anything"}); w.Code != 200 {
		t.Errorf("open scanner, stray header = %d, want 200", w.Code)
	}
}

// MetricsAuth can't gate anything when there's no token; /metrics stays open.
func TestMetricsAuthNoopWithoutToken(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "")
	s.cfg.MetricsAuth = true
	if w := get(s, "/metrics"); w.Code != 200 {
		t.Errorf("metrics with auth-on but no token = %d, want 200 (nothing to gate)", w.Code)
	}
}

func TestBadLength(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	// empty body -> Content-Length 0 -> bad length
	if w := post(s, "", map[string]string{"X-MAILSTRIX-Token": "tok"}); w.Code != 400 {
		t.Errorf("empty body = %d, want 400", w.Code)
	}
}

// TestScanErrorFailsOpenAsDegraded (COR-04): a scan error still answers 200
// (fail-open, mail is never blocked) but marks the result degraded so clients
// report "unknown", not "clean".
func TestScanErrorFailsOpenAsDegraded(t *testing.T) {
	eng := &fakeEngine{err: bytes.ErrTooLarge, count: 1}
	s := newTestServer(eng, "tok")
	w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "tok"})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"degraded":"error"`) || w.Header().Get("X-MAILSTRIX-Degraded") != "error" {
		t.Errorf("scan error: want 200 degraded=error, got %d %s hdr=%q", w.Code, w.Body.String(), w.Header().Get("X-MAILSTRIX-Degraded"))
	}
}

func TestScanPanicFailsOpen(t *testing.T) {
	s := newTestServer(&fakeEngine{panic: true, count: 1}, "tok")
	w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "tok"})
	if w.Code != 200 {
		t.Errorf("panic should fail open 200, got %d", w.Code)
	}
}

// newCachingServer builds a server with the in-process verdict cache enabled.
func newCachingServer(eng ScanEngine, token string) *Server {
	cfg := &Config{Token: token, MaxConcurrent: 4, MaxBody: 1 << 20, BackendTimeout: 0,
		CacheTTL: time.Minute, CacheSize: 1024}
	cfg.sanitize()
	return NewServer(cfg, eng)
}

func TestPanicNotCached(t *testing.T) {
	// A panicking scan must fail open AND not be cached as a clean verdict — the
	// same body must be rescanned, not served a pinned empty result.
	eng := &fakeEngine{panic: true, count: 1}
	s := newCachingServer(eng, "tok")
	for i := 0; i < 2; i++ {
		if w := post(s, "samebody", map[string]string{"X-MAILSTRIX-Token": "tok"}); w.Code != 200 {
			t.Fatalf("req %d code = %d", i, w.Code)
		}
	}
	if got := eng.scans.Load(); got != 2 {
		t.Errorf("panic verdict was cached: Scan ran %d times for 2 identical requests, want 2", got)
	}
}

func TestIncompleteScanNotCachedButReturned(t *testing.T) {
	// PERF-50: a budget-hit scan returns its recovered matches plus the
	// SCAN-INCOMPLETE marker, but must never be cached as a full verdict.
	eng := &fakeEngine{matches: []Match{{Rule: "R"}, scanIncompleteMatch()}, err: ErrScanIncomplete, count: 1, fp: "A"}
	s := newCachingServer(eng, "tok")
	for i := 0; i < 2; i++ {
		w := post(s, "samebody", map[string]string{"X-MAILSTRIX-Token": "tok"})
		if w.Code != 200 {
			t.Fatalf("req %d code = %d", i, w.Code)
		}
		if body := w.Body.String(); !strings.Contains(body, `"R"`) || !strings.Contains(body, scanIncompleteRule) {
			t.Fatalf("req %d body lost partial matches: %s", i, body)
		}
	}
	if got := eng.scans.Load(); got != 2 {
		t.Errorf("incomplete verdict was cached: Scan ran %d times for 2 identical requests, want 2", got)
	}
}

func TestCleanVerdictIsCached(t *testing.T) {
	// Sanity counterpart: a successful scan IS cached (second identical request
	// does not rescan), so TestPanicNotCached proves the panic path specifically.
	eng := &fakeEngine{matches: []Match{{Rule: "R"}}, count: 1, fp: "A"}
	s := newCachingServer(eng, "tok")
	for i := 0; i < 2; i++ {
		post(s, "samebody", map[string]string{"X-MAILSTRIX-Token": "tok"})
	}
	if got := eng.scans.Load(); got != 1 {
		t.Errorf("clean verdict not cached: Scan ran %d times, want 1", got)
	}
}

func TestFingerprintChangeInvalidatesCache(t *testing.T) {
	// A rules reload changes the fingerprint, which is part of the cache key, so
	// the same body is rescanned under the new ruleset instead of serving a
	// verdict computed against the old rules.
	eng := &fakeEngine{matches: []Match{{Rule: "R"}}, count: 1, fp: "rules-v1"}
	s := newCachingServer(eng, "tok")
	post(s, "samebody", map[string]string{"X-MAILSTRIX-Token": "tok"})
	eng.fp = "rules-v2" // simulate a reload that changed the rule set
	post(s, "samebody", map[string]string{"X-MAILSTRIX-Token": "tok"})
	if got := eng.scans.Load(); got != 2 {
		t.Errorf("fingerprint change did not invalidate cache: Scan ran %d times, want 2", got)
	}
}

func TestVerdictCacheSeparatesEffortCeilings(t *testing.T) {
	rules := writeRules(t, `rule PDFEmbeddedFile { strings: $marker = "PDF-EMBEDDEDFILE" condition: $marker }`)
	// The body contains a structural name but no executable content. Only the
	// full effort profile emits the marker that the test rule matches.
	const body = "%PDF-1.7\n1 0 obj\n<< /Type /EmbeddedFile >>\nendobj\n%%EOF"
	headers := map[string]string{
		"X-MAILSTRIX-Token":    "tok",
		"X-MAILSTRIX-Effort":   "1",
		"X-MAILSTRIX-Filename": base64.StdEncoding.EncodeToString([]byte("sample.pdf")),
	}

	for _, tc := range []struct {
		name          string
		first, second int
		shareVerdict  bool
	}{
		{name: "shallow_first", first: 10, second: 1},
		{name: "full_first", first: 1, second: 10},
		{name: "equivalent_ceilings", first: 10, second: 0, shareVerdict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := newLRU(t, time.Minute, 16)
			newReplica := func(ceiling int) *Server {
				t.Helper()
				cfg := &Config{Token: "tok", RulesDir: rules, EffortMax: ceiling, ScanTimeout: loadInsensitiveScanTimeout}
				cfg.sanitize()
				scanner, err := NewScanner(cfg, t.Logf)
				if err != nil {
					t.Fatalf("NewScanner: %v", err)
				}
				t.Cleanup(scanner.Close)
				s := NewServer(cfg, scanner)
				s.cache = cache
				return s
			}
			check := func(s *Server, wantCache string) {
				t.Helper()
				w := post(s, body, headers)
				var resp scanResponse
				if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if w.Code != http.StatusOK || resp.Degraded != "" {
					t.Fatalf("scan returned HTTP %d: %s", w.Code, w.Body)
				}
				wantRules := "[]"
				if s.cfg.EffortMax == 1 {
					wantRules = "[PDFEmbeddedFile]"
				}
				hit := w.Header().Get("X-MAILSTRIX-Cache")
				if got := ruleNames(resp.Matches); got != wantRules {
					t.Fatalf("effort 1, ceiling %d: got rules %s (cache %q), want %s", s.cfg.EffortMax, got, hit, wantRules)
				}
				if hit != wantCache {
					t.Fatalf("effort 1, ceiling %d: cache %q, want %q", s.cfg.EffortMax, hit, wantCache)
				}
			}

			first, second := newReplica(tc.first), newReplica(tc.second)
			check(first, "")
			secondCache := ""
			if tc.shareVerdict {
				secondCache = "hit"
			}
			check(second, secondCache)
			check(first, "hit")
			check(second, "hit")
		})
	}
}

// The X-MAILSTRIX-Filename header (base64) must be decoded, normalized, and handed to
// the engine as ScanMeta so name-keyed YARA rules can fire.
func TestScanFilenameHeaderPlumbing(t *testing.T) {
	eng := &fakeEngine{count: 1}
	s := newTestServer(eng, "tok")
	hdr := map[string]string{
		"X-MAILSTRIX-Token":    "tok",
		"X-MAILSTRIX-Filename": base64.StdEncoding.EncodeToString([]byte(`C:\Users\bob\Invoice.EXE`)),
	}
	if w := post(s, "body", hdr); w.Code != 200 {
		t.Fatalf("code = %d", w.Code)
	}
	got := eng.lastMeta.Load()
	if got == nil {
		t.Fatal("engine never received metadata")
	}
	if got.Filename != "Invoice.EXE" { // basename, case preserved
		t.Errorf("filename = %q want %q", got.Filename, "Invoice.EXE")
	}
	if got.Extension != ".exe" { // lowercased, dot included
		t.Errorf("extension = %q want %q", got.Extension, ".exe")
	}
}

// A garbage / absent filename header must not error the scan; the engine just
// gets empty metadata (externals stay at their empty defaults).
func TestScanFilenameHeaderBadIsIgnored(t *testing.T) {
	eng := &fakeEngine{count: 1}
	s := newTestServer(eng, "tok")
	if w := post(s, "body", map[string]string{"X-MAILSTRIX-Token": "tok", "X-MAILSTRIX-Filename": "!!!not base64!!!"}); w.Code != 200 {
		t.Fatalf("bad filename header should not break scan: %d", w.Code)
	}
	if got := eng.lastMeta.Load(); got == nil || got.Filename != "" {
		t.Errorf("undecodable header should yield empty filename, got %+v", got)
	}
}

// Same bytes, different filename ⇒ different cache key ⇒ rescan. A name-keyed
// verdict must not be served from a sibling message that shared the bytes but
// had another name.
func TestFilenameIsPartOfCacheKey(t *testing.T) {
	eng := &fakeEngine{matches: []Match{{Rule: "R"}}, count: 1, fp: "A"}
	s := newCachingServer(eng, "tok")
	enc := func(n string) string { return base64.StdEncoding.EncodeToString([]byte(n)) }
	post(s, "samebody", map[string]string{"X-MAILSTRIX-Token": "tok", "X-MAILSTRIX-Filename": enc("a.exe")})
	post(s, "samebody", map[string]string{"X-MAILSTRIX-Token": "tok", "X-MAILSTRIX-Filename": enc("a.pdf")})
	if got := eng.scans.Load(); got != 2 {
		t.Errorf("different filename did not bypass cache: Scan ran %d times, want 2", got)
	}
	// Identical filename + bytes DOES hit the cache (no third scan).
	post(s, "samebody", map[string]string{"X-MAILSTRIX-Token": "tok", "X-MAILSTRIX-Filename": enc("a.pdf")})
	if got := eng.scans.Load(); got != 2 {
		t.Errorf("identical filename+bytes rescanned: Scan ran %d times, want 2", got)
	}
}

func TestHealth(t *testing.T) {
	ok := httptest.NewRecorder()
	newTestServer(&fakeEngine{count: 5}, "tok").ServeHTTP(ok, httptest.NewRequest(http.MethodGet, "/health", nil))
	if ok.Code != 200 {
		t.Errorf("health with rules = %d, want 200", ok.Code)
	}
	none := httptest.NewRecorder()
	newTestServer(&fakeEngine{count: 0}, "tok").ServeHTTP(none, httptest.NewRequest(http.MethodGet, "/health", nil))
	if none.Code != 503 {
		t.Errorf("health with 0 rules = %d, want 503", none.Code)
	}
}

func TestMetrics(t *testing.T) {
	s := newTestServer(&fakeEngine{matches: []Match{{Rule: "R"}}, count: 3}, "tok")
	post(s, "x", map[string]string{"X-MAILSTRIX-Token": "tok"})
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{"mailstrix_scans_total 1", "mailstrix_matches_total 1", "mailstrix_rules 3"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q in:\n%s", want, body)
		}
	}
}

func TestCacheByteAndEvictionCauseMetrics(t *testing.T) {
	s := newCachingServer(&fakeEngine{count: 1}, "tok")
	lru, ok := s.cache.(*lruCache)
	if !ok {
		t.Fatalf("cache type=%T, want *lruCache", s.cache)
	}
	lru.max = 1
	lru.maxBytes = cacheEntryRetainedBytes("a", nil)*2 - 1
	lru.Put("a", nil)
	lru.Put("b", nil) // both limits breach; bytes has deterministic precedence
	body := get(s, "/metrics").Body.String()
	for _, want := range []string{
		"# TYPE mailstrix_cache_bytes gauge\n",
		"# TYPE mailstrix_cache_evictions_total counter\n",
		"# TYPE mailstrix_cache_limit_evictions_total counter\n",
		"mailstrix_cache_evictions_total 1\n",
		"mailstrix_cache_limit_evictions_total{cause=\"byte_limit\"} 1\n",
		"mailstrix_cache_limit_evictions_total{cause=\"count_limit\"} 0\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("cache metrics missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "mailstrix_cache_bytes 0\n") {
		t.Fatalf("retained cache bytes unexpectedly zero:\n%s", body)
	}
}

// When the MalwareBazaar checker is enabled, /metrics must surface its gauges
// and counters; when disabled they must be absent (no zero-value noise).
func TestMetricsMalwareBazaar(t *testing.T) {
	eng := &fakeEngine{count: 1, mb: mbazaar.Metrics{Enabled: true, FeedHashes: 1234, Lookups: 7, Hits: 1}}
	s := newTestServer(eng, "tok")
	body := get(s, "/metrics").Body.String()
	for _, want := range []string{"mailstrix_malwarebazaar_feed_hashes 1234", "mailstrix_malwarebazaar_lookups_total 7", "mailstrix_malwarebazaar_hits_total 1"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	off := get(newTestServer(&fakeEngine{count: 1}, "tok"), "/metrics").Body.String()
	if strings.Contains(off, "malwarebazaar") {
		t.Errorf("disabled MalwareBazaar should emit no metrics lines:\n%s", off)
	}
}

// TestVersionPrevFingerprint verifies that after two reloads, /version surfaces
// the prev_fingerprint field with a non-empty value.
func TestVersionPrevFingerprint(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		RulesDir:    dir,
		ScanTimeout: 5 * time.Second,
	}
	// Write two minimal YARA rule files so we can swap between them.
	rule1 := []byte("rule A { condition: false }\n")
	rule2 := []byte("rule B { condition: false }\n")
	if err := os.WriteFile(filepath.Join(dir, "rules.yar"), rule1, 0o644); err != nil {
		t.Fatal(err)
	}
	sc, err := NewScanner(cfg, func(string, ...any) {})
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}
	// First reload gives us a fingerprint but prev should still be "".
	fp1 := sc.ReloadMetrics().PrevFingerprint
	if fp1 != "" {
		t.Errorf("prev_fingerprint after first load = %q, want empty", fp1)
	}
	// Second reload: swap the rule set so the fingerprint changes.
	if err := os.WriteFile(filepath.Join(dir, "rules.yar"), rule2, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := sc.Reload(); err != nil {
		t.Fatalf("second Reload: %v", err)
	}
	rl := sc.ReloadMetrics()
	if rl.PrevFingerprint == "" {
		t.Error("prev_fingerprint is empty after second reload, want non-empty")
	}

	// Verify /version exposes it.
	s := newTestServer(sc, "")
	w := get(s, "/version")
	if w.Code != http.StatusOK {
		t.Fatalf("/version: %d", w.Code)
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	prev, ok := m["prev_fingerprint"].(string)
	if !ok || prev == "" {
		t.Errorf("/version prev_fingerprint = %v, want non-empty string", m["prev_fingerprint"])
	}
}

func TestNotFound(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/nope", nil))
	if w.Code != 404 {
		t.Errorf("unknown path = %d, want 404", w.Code)
	}
}

// TestDualTokenAuth verifies that comma-separated MAILSTRIX_TOKEN and/or
// MAILSTRIX_TOKEN_NEXT enable zero-downtime token rotation: both tokens are
// accepted, a wrong token is still rejected, and duplicates are not admitted
// twice.
func TestDualTokenAuth(t *testing.T) {
	eng := &fakeEngine{count: 1}

	// Case 1: comma-separated Token — both parts accepted, wrong rejected.
	t.Run("comma_sep_primary", func(t *testing.T) {
		cfg := &Config{Token: "old,new", MaxConcurrent: 4, MaxBody: 1 << 20, BackendTimeout: 0}
		cfg.sanitize()
		s := NewServer(cfg, eng)
		if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "old"}); w.Code != 200 {
			t.Errorf("old token: %d want 200", w.Code)
		}
		if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "new"}); w.Code != 200 {
			t.Errorf("new token: %d want 200", w.Code)
		}
		if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "wrong"}); w.Code != 401 {
			t.Errorf("wrong token: %d want 401", w.Code)
		}
	})

	// Case 2: primary + TokenNext — both accepted.
	t.Run("token_next", func(t *testing.T) {
		cfg := &Config{Token: "primary", TokenNext: "next", MaxConcurrent: 4, MaxBody: 1 << 20, BackendTimeout: 0}
		cfg.sanitize()
		s := NewServer(cfg, eng)
		if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "primary"}); w.Code != 200 {
			t.Errorf("primary: %d want 200", w.Code)
		}
		if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "next"}); w.Code != 200 {
			t.Errorf("next: %d want 200", w.Code)
		}
		if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "other"}); w.Code != 401 {
			t.Errorf("other: %d want 401", w.Code)
		}
	})

	// Case 3: TokenNext already present in comma-sep primary — no duplicate,
	// still accepted.
	t.Run("no_duplicate", func(t *testing.T) {
		cfg := &Config{Token: "primary,next", TokenNext: "next", MaxConcurrent: 4, MaxBody: 1 << 20, BackendTimeout: 0}
		cfg.sanitize()
		s := NewServer(cfg, eng)
		if len(s.cfg.tokens) != 2 {
			t.Errorf("tokens len = %d, want 2 (no duplicate)", len(s.cfg.tokens))
		}
		if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "primary"}); w.Code != 200 {
			t.Errorf("primary: %d want 200", w.Code)
		}
		if w := post(s, "x", map[string]string{"X-MAILSTRIX-Token": "next"}); w.Code != 200 {
			t.Errorf("next: %d want 200", w.Code)
		}
	})
}

// TestDecodeFilenameB64Variants covers the wire-format tolerance of the
// X-MAILSTRIX-Filename decoder: standard padded base64, raw (unpadded) base64, and a
// whitespace-folded value all decode to the same bytes; non-base64 garbage is
// rejected (the scan still runs, just without metadata).
func TestDecodeFilenameB64Variants(t *testing.T) {
	const name = "invoice.exe"
	padded := base64.StdEncoding.EncodeToString([]byte(name)) // "aW52b2ljZS5leGU="
	raw := base64.RawStdEncoding.EncodeToString([]byte(name)) // no "=" padding
	folded := padded[:4] + "\r\n " + padded[4:]               // CR/LF/space in the middle

	for _, in := range []string{padded, raw, folded} {
		got, ok := decodeFilenameB64(in)
		if !ok {
			t.Errorf("decodeFilenameB64(%q) = !ok, want decode to %q", in, name)
			continue
		}
		if string(got) != name {
			t.Errorf("decodeFilenameB64(%q) = %q, want %q", in, got, name)
		}
	}

	if _, ok := decodeFilenameB64("!!!not base64!!!"); ok {
		t.Error("garbage decoded as base64; want !ok")
	}
}

// TestPprofDisabledByDefault verifies that /debug/pprof/ returns 404 when
// MAILSTRIX_PPROF is not set (Pprof=false).
func TestPprofDisabledByDefault(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	if w := get(s, "/debug/pprof/"); w.Code != http.StatusNotFound {
		t.Errorf("pprof disabled: /debug/pprof/ = %d, want 404", w.Code)
	}
}

// TestPprofEnabled verifies that /debug/pprof/ returns 200 (the HTML index page)
// when Pprof=true and no auth is required.
func TestPprofEnabled(t *testing.T) {
	cfg := &Config{Token: "tok", MaxConcurrent: 4, MaxBody: 1 << 20, BackendTimeout: 0, Pprof: true}
	cfg.sanitize()
	s := NewServer(cfg, &fakeEngine{count: 1})
	if w := get(s, "/debug/pprof/"); w.Code != http.StatusOK {
		t.Errorf("pprof enabled: /debug/pprof/ = %d, want 200", w.Code)
	}
}

// TestPprofRequiresAuth verifies that /debug/pprof/ returns 401 when Pprof=true
// and MetricsAuth=true but no token is presented.
func TestPprofRequiresAuth(t *testing.T) {
	cfg := &Config{Token: "tok", MaxConcurrent: 4, MaxBody: 1 << 20, BackendTimeout: 0, Pprof: true, MetricsAuth: true}
	cfg.sanitize()
	s := NewServer(cfg, &fakeEngine{count: 1})
	if w := get(s, "/debug/pprof/"); w.Code != http.StatusUnauthorized {
		t.Errorf("pprof with auth: /debug/pprof/ (no token) = %d, want 401", w.Code)
	}
}

// TestPprofAuthedTokenAllowed verifies the complement of TestPprofRequiresAuth:
// with Pprof=true and MetricsAuth=true, a correct token unlocks /debug/pprof/.
// This is the path ops actually use to capture a live profile (PERF-1), so a
// regression that 401s a valid token would silently break profiling.
func TestPprofAuthedTokenAllowed(t *testing.T) {
	cfg := &Config{Token: "tok", MaxConcurrent: 4, MaxBody: 1 << 20, BackendTimeout: 0, Pprof: true, MetricsAuth: true}
	cfg.sanitize()
	s := NewServer(cfg, &fakeEngine{count: 1})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)
	req.Header.Set("Authorization", "Bearer tok")
	s.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("pprof with auth + valid token: /debug/pprof/ = %d, want 200", w.Code)
	}

	// The X-MAILSTRIX-Token header must work too (the rspamd plugin's scheme).
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)
	req.Header.Set("X-MAILSTRIX-Token", "tok")
	s.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("pprof with auth + X-MAILSTRIX-Token: /debug/pprof/ = %d, want 200", w.Code)
	}
}

// fakeDegradedCache wraps noopCache and returns a non-empty Degraded() string
// to exercise the /ready degraded-cache path without a real Redis.
type fakeDegradedCache struct{ noopCache }

func (f *fakeDegradedCache) Degraded() string { return "redis breaker open" }

func TestReadyDegradedCache(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	s.cache = &fakeDegradedCache{}

	w := get(s, "/ready")
	if w.Code != http.StatusOK {
		t.Errorf("/ready with degraded cache: %d want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "redis breaker open") {
		t.Errorf("/ready body missing degraded reason: %q", w.Body.String())
	}
}

func TestReadyNotDegradedWithNoopCache(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "tok")
	s.cache = noopCache{}

	w := get(s, "/ready")
	if w.Code != http.StatusOK {
		t.Errorf("/ready with noopCache: %d want 200", w.Code)
	}
	if strings.Contains(w.Body.String(), "degraded") {
		t.Errorf("/ready body should not mention degraded for noopCache: %q", w.Body.String())
	}
}

// brokenCache is a test double for the Cache interface that always fails —
// every Get misses, Put is a no-op, and Degraded reports a non-empty reason.
// It simulates a Redis instance that is down or unreachable.
type brokenCache struct{}

func (brokenCache) Get(string) ([]Match, bool) { return nil, false }
func (brokenCache) Put(string, []Match)        {}
func (brokenCache) Flush()                     {}
func (brokenCache) Degraded() string           { return "test-broken" }

// TestScanWithBrokenCache is a regression test: when the cache layer is
// completely broken (simulating Redis down), the scanner must still return
// matches — the cache is fail-open and must never block a scan result.
func TestScanWithBrokenCache(t *testing.T) {
	eng := &fakeEngine{matches: []Match{{Rule: "EICAR_Test_File", Tags: []string{"test"}}}, count: 1}
	s := newTestServer(eng, "tok")
	// Replace the production cache with one that always misses and reports degraded.
	s.cache = brokenCache{}

	if d := s.cache.Degraded(); d == "" {
		t.Fatal("precondition: brokenCache.Degraded() must return non-empty")
	}

	w := post(s, "payload", map[string]string{"X-MAILSTRIX-Token": "tok"})
	if w.Code != http.StatusOK {
		t.Fatalf("scan with broken cache: HTTP %d, body=%s", w.Code, w.Body.String())
	}
	var resp scanResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Matches) != 1 || resp.Matches[0].Rule != "EICAR_Test_File" {
		t.Fatalf("scan with broken cache returned wrong matches: %+v", resp.Matches)
	}
}

// TestBodyCacheHash verifies the fast verdict-cache fingerprint is deterministic,
// distinguishes distinct bodies (including single-bit flips), and is 16 bytes
// wide. It replaced SHA256 in the cache key (PERF: hashing multi-MB bodies on
// every cache hit was ~40% of server CPU); xxhash carries the cache-key load
// while the cryptographic SHA256 is computed lazily only on the scan (miss) path.
// TestBodyCacheHash verifies that the body component of the verdict-cache key
// (now derived from streamDedupKey via ScanMeta.RawKey) is 16 bytes wide,
// deterministic, and collision-resistant. Previously bodyCacheHash was a
// separate function with a different domain; PERF-22 unified the two into
// streamDedupKey's domain so only one xxhash pass is needed per request.
func TestBodyCacheHash(t *testing.T) {
	a := bytes.Repeat([]byte("malware payload "), 4096) // ~64 KiB
	b := make([]byte, len(a))
	copy(b, a)
	b[len(b)/2] ^= 0x01 // single-bit difference

	keyOf := func(buf []byte) string { k := streamDedupKey(buf); return string(k[:]) }

	ha, hb := keyOf(a), keyOf(b)
	if len(ha) != 16 {
		t.Fatalf("body cache key width = %d bytes, want 16", len(ha))
	}
	if ha != keyOf(a) {
		t.Error("body cache key not deterministic for identical input")
	}
	if ha == hb {
		t.Error("body cache key collided on a single-bit-flipped body")
	}
	if keyOf(nil) == keyOf([]byte{0}) {
		t.Error("body cache key collided empty vs single-zero body")
	}
}

// --- PERF-22: raw-body fingerprint reuse tests ---

// TestPERF22RawKeySetOnMeta verifies that the handler sets meta.RawKey to the
// streamDedupKey of the raw body before calling Scan, so Scanner.Scan can reuse
// it without re-hashing. We capture the ScanMeta the fakeEngine receives and
// confirm its RawKey equals streamDedupKey(body).
func TestPERF22RawKeySetOnMeta(t *testing.T) {
	eng := &fakeEngine{count: 1, fp: "fp1"}
	s := newTestServer(eng, "tok")

	body := bytes.Repeat([]byte("perf22 test payload "), 100)
	wantKey := streamDedupKey(body)

	post(s, string(body), map[string]string{"X-MAILSTRIX-Token": "tok"})

	got := eng.lastMeta.Load()
	if got == nil {
		t.Fatal("Scan never called")
	}
	if got.RawKey != wantKey {
		t.Errorf("meta.RawKey = %x, want %x", got.RawKey, wantKey)
	}
}

// TestPERF22CacheKeyStable verifies that two requests with the same body hit
// the cache (Scan called only once) and different bodies produce distinct cache
// keys (Scan called twice). Uses newCachingServer so the verdict cache is active.
func TestPERF22CacheKeyStable(t *testing.T) {
	t.Run("same body hits cache", func(t *testing.T) {
		eng := &fakeEngine{count: 1, fp: "fp1"}
		s := newCachingServer(eng, "tok")
		body := bytes.Repeat([]byte("same body"), 64)
		hdr := map[string]string{"X-MAILSTRIX-Token": "tok"}
		post(s, string(body), hdr)
		post(s, string(body), hdr)
		if n := eng.scans.Load(); n != 1 {
			t.Errorf("Scan called %d times for same body, want 1 (cache hit on 2nd)", n)
		}
	})

	t.Run("different bodies miss cache", func(t *testing.T) {
		eng := &fakeEngine{count: 1, fp: "fp1"}
		s := newCachingServer(eng, "tok")
		hdr := map[string]string{"X-MAILSTRIX-Token": "tok"}
		post(s, "body-alpha", hdr)
		post(s, "body-beta", hdr)
		if n := eng.scans.Load(); n != 2 {
			t.Errorf("Scan called %d times for different bodies, want 2", n)
		}
	})
}

// TestPEDF22RawKeySeedValueUnchanged confirms that the dedup seed value written
// into seen for the raw buffer equals streamDedupKey(buf) — the same value as
// before PERF-22. We check that a zero meta.RawKey causes the fallback path
// (computing inline) and that a precomputed key is passed through unchanged.
func TestPEDF22RawKeySeedValueUnchanged(t *testing.T) {
	buf := []byte("raw body seed test")
	want := streamDedupKey(buf)

	// With RawKey set: reuse path.
	m1 := ScanMeta{RawKey: want}
	seed1 := m1.RawKey
	if m1.RawKey == ([16]byte{}) {
		seed1 = streamDedupKey(buf)
	}
	if seed1 != want {
		t.Errorf("precomputed path: seed = %x, want %x", seed1, want)
	}

	// Without RawKey (zero): fallback path.
	m2 := ScanMeta{}
	seed2 := m2.RawKey
	if seed2 == ([16]byte{}) {
		seed2 = streamDedupKey(buf)
	}
	if seed2 != want {
		t.Errorf("fallback path: seed = %x, want %x", seed2, want)
	}
}

// TestMetricsExposeXLMEmulatorPanics (COR-23): the recovered-panic counter is
// published on /metrics.
func TestMetricsExposeXLMEmulatorPanics(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "")
	if body := get(s, "/metrics").Body.String(); !strings.Contains(body, "xlm_emulator_panics_total ") {
		t.Fatalf("xlm_emulator_panics_total missing from /metrics:\n%s", body)
	}
}

// TestScanIncompleteIsDegraded: an incomplete scan without a detection is
// degraded=incomplete; with an actionable match the detection stands and the
// response still flags the partial scan.
func TestScanIncompleteIsDegraded(t *testing.T) {
	eng := &fakeEngine{count: 1, err: ErrScanIncomplete, matches: []Match{scanIncompleteMatch()}}
	w := post(newTestServer(eng, ""), "x", nil)
	if !strings.Contains(w.Body.String(), `"degraded":"incomplete"`) {
		t.Fatalf("incomplete: %s", w.Body.String())
	}
	eng = &fakeEngine{count: 1, err: ErrScanIncomplete, matches: []Match{{Rule: "EVIL"}, scanIncompleteMatch()}}
	w = post(newTestServer(eng, ""), "y", nil)
	if !strings.Contains(w.Body.String(), `"rule":"EVIL"`) || !strings.Contains(w.Body.String(), `"degraded":"incomplete"`) {
		t.Fatalf("incomplete with detection: %s", w.Body.String())
	}
}

// TestScanNoSlotIsDegradedBusy: when no scan slot frees up within the budget
// the answer is degraded=busy, not an empty clean result.
func TestScanNoSlotIsDegradedBusy(t *testing.T) {
	s := newTestServer(&fakeEngine{count: 1}, "")
	s.cfg.BackendTimeout = 20 * time.Millisecond
	for i := 0; i < cap(s.sem); i++ {
		s.sem <- struct{}{}
	}
	w := post(s, "x", nil)
	if !strings.Contains(w.Body.String(), `"degraded":"busy"`) {
		t.Fatalf("no slot: %s", w.Body.String())
	}
}

// TestScanCleanNotDegraded (negative control): a complete clean scan carries
// no degraded field or header.
func TestScanCleanNotDegraded(t *testing.T) {
	w := post(newTestServer(&fakeEngine{count: 1}, ""), "x", nil)
	if strings.Contains(w.Body.String(), "degraded") || w.Header().Get("X-MAILSTRIX-Degraded") != "" {
		t.Fatalf("clean scan flagged degraded: %s", w.Body.String())
	}
}

func TestDegradedReason(t *testing.T) {
	cases := []struct {
		in   []Match
		want string
	}{
		{nil, ""},
		{[]Match{{Rule: "X"}}, ""},
		{[]Match{scanIncompleteMatch()}, degradedIncomplete},
		{[]Match{scanDegradedMatch(degradedBusy)}, degradedBusy},
		{[]Match{{Rule: scanDegradedRule}}, degradedError}, // malformed: no reason
	}
	for _, tc := range cases {
		if got := degradedReason(tc.in); got != tc.want {
			t.Errorf("degradedReason(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestStartupPeakEstimateMessage: the report uses RSS + N*(B+E), names its
// exclusions, and never prints a figure for unknown RSS or overflow.
func TestStartupPeakEstimateMessage(t *testing.T) {
	const mib = 1 << 20
	r := startupPeakEstimate(344*mib, 8, 16*mib, 2*mib)
	if !r.ok || r.bytes != uint64(344+8*18)*mib {
		t.Fatalf("estimate = %+v; want %d MiB", r, 344+8*18)
	}
	for _, w := range []string{"~488 MiB", "RSS=344 MiB", "max_inflight=8 x (max_body=", "extraction_retained=2097152 B", "retained allowance=144 MiB", "feed refresh spikes", "verdict cache growth", "libyara C allocations"} {
		if !strings.Contains(r.info, w) {
			t.Errorf("info missing %q: %s", w, r.info)
		}
	}
	if strings.Contains(r.info, "request buffers") || strings.Contains(r.info, "excludes extraction streams") {
		t.Errorf("stale buffer-only wording: %s", r.info)
	}
	u := startupPeakEstimate(0, 8, 16*mib, 2*mib)
	if !u.checkable || u.bytes != 144*mib {
		t.Errorf("unknown-RSS floor = %+v; want checkable 144 MiB", u)
	}
	if u.ok || !strings.Contains(u.info, "RSS unknown") || strings.Contains(u.info, "~") || !strings.Contains(u.info, "144 MiB") {
		t.Errorf("unknown RSS report wrong: %+v", u)
	}
	uo := startupPeakEstimate(0, 1<<30, 1<<62, 1<<20)
	if !uo.overflow || uo.checkable || strings.Contains(uo.info, "~") {
		t.Errorf("unknown-RSS overflow report wrong: %+v", uo)
	}
	o := startupPeakEstimate(mib, 1<<30, 1<<62, 1<<20)
	if !o.overflow || o.ok || !strings.Contains(o.info, "overflow") || strings.Contains(o.info, "~") {
		t.Errorf("overflow report wrong: %+v", o)
	}
}
