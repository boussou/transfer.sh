package server

import (
	"bytes"
	"encoding/base64"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/dutchcoders/transfer.sh/server/storage"
	"github.com/gorilla/mux"
)

func testLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

func basicAuthEncode(userPass string) string {
	return base64.StdEncoding.EncodeToString([]byte(userPass))
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

func mustLocalStorage(t *testing.T) storage.Storage {
	t.Helper()
	st, err := storage.NewLocalStorage(t.TempDir(), testLogger())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// --- token generation ---

// Tokens must use the whole alphabet: an earlier off-by-one dropped the last
// symbol ("Z") from every token.
func TestTokenUsesFullAlphabet(t *testing.T) {
	seen := map[byte]bool{}
	for i := 0; i < 20000; i++ {
		tok := token(1)
		if len(tok) != 1 {
			t.Fatalf("token %q has length %d, want 1", tok, len(tok))
		}
		seen[tok[0]] = true
	}

	if !seen['Z'] {
		t.Fatal("'Z' (the last symbol) was never generated")
	}
	if !seen['0'] {
		t.Fatal("'0' (the first symbol) was never generated")
	}
}

func TestTokenCharsetLengthAndUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		tok := token(10)
		if len(tok) != 10 {
			t.Fatalf("token %q has length %d, want 10", tok, len(tok))
		}
		for _, c := range tok {
			if !strings.ContainsRune(SYMBOLS, c) {
				t.Fatalf("token %q contains %q outside the alphabet", tok, c)
			}
		}
		if seen[tok] {
			t.Fatalf("duplicate token %q", tok)
		}
		seen[tok] = true
	}
}

func TestTokenEdgeLengths(t *testing.T) {
	if tok := token(0); tok != "" {
		t.Fatalf("token(0) = %q, want empty", tok)
	}
	if tok := token(-1); tok != "" {
		t.Fatalf("token(-1) = %q, want empty", tok)
	}
}

// Tokens are generated from handler goroutines; run with -race this checks
// that they are safe to generate concurrently (the math/rand source they
// used to share was not).
func TestTokenConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	toks := make(chan string, 8*200)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				toks <- token(10)
			}
		}()
	}
	wg.Wait()
	close(toks)

	seen := map[string]bool{}
	for tok := range toks {
		if seen[tok] {
			t.Fatalf("duplicate token %q", tok)
		}
		seen[tok] = true
	}
}

// --- archive key parsing ---

func TestParseArchiveKeysValid(t *testing.T) {
	got, err := parseArchiveKeys("tok/a.txt,tok/b.txt", "")
	if err != nil {
		t.Fatalf("valid keys rejected: %s", err)
	}
	if len(got) != 2 || got[0].token != "tok" || got[0].filename != "a.txt" || got[0].name != "a.txt" {
		t.Fatalf("unexpected parse result: %+v", got)
	}
}

func TestParseArchiveKeysInvalid(t *testing.T) {
	invalid := []string{
		"",           // empty
		"foo",        // no slash at all (used to panic)
		"tok/",       // empty filename
		"/tok",       // empty token
		"..",         // bare dot-dot
		"tok/..",     // dot-dot filename
		"../tok/a",   // dot-dot token
		"tok/../a",   // three segments
		"tok/a/b",    // three segments
		"tok/a.txt,", // trailing empty key
	}
	for _, files := range invalid {
		if _, err := parseArchiveKeys(files, ""); err == nil {
			t.Fatalf("parseArchiveKeys(%q) accepted, want rejection", files)
		}
	}
}

// The archive handlers used to panic (index out of range) on keys without a
// slash, and accepted "." and ".." segments that could escape the token
// directory on the storage backend. They must answer 400 instead.
func TestArchiveHandlersRejectMalformedKeys(t *testing.T) {
	srvr, _ := newLimitTestServer(t)

	invalid := []string{"foo", "tok/../secret.txt", "..", "tok/..", "", "tok/a.txt/extra"}
	for _, ext := range []string{"zip", "tar", "tar.gz"} {
		handler := map[string]http.HandlerFunc{
			"zip":    srvr.zipHandler,
			"tar":    srvr.tarHandler,
			"tar.gz": srvr.tarGzHandler,
		}[ext]

		for _, files := range invalid {
			req := httptest.NewRequest("GET", "/("+files+")."+ext, nil)
			req = mux.SetURLVars(req, map[string]string{"files": files})
			w := httptest.NewRecorder()
			handler(w, req)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s with keys %q: status %d, want 400", ext, files, w.Code)
			}
		}
	}
}

// A valid key still produces a normal archive.
func TestArchiveHandlerValidKey(t *testing.T) {
	srvr, st := newLimitTestServer(t)
	putTestFile(t, st, "a.txt", []byte("hello"))
	putTestMetadata(t, st, "a.txt", metadata{ContentType: "text/plain", MaxDownloads: -1})

	files := "tok/a.txt"
	req := httptest.NewRequest("GET", "/("+files+").zip", nil)
	req = mux.SetURLVars(req, map[string]string{"files": files})
	w := httptest.NewRecorder()
	srvr.zipHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", w.Code)
	}
}

// --- basic authentication ---

// An htpasswd-only deployment used to authorize the empty "empty:empty"
// Basic credential, because authUser and authPass are both empty strings and
// the comparison matched them.
func TestBasicAuthEmptyCredentialsRejected(t *testing.T) {
	htpasswd := t.TempDir() + "/htpasswd"
	if err := writeFile(htpasswd, "bob:s3cret\n"); err != nil {
		t.Fatal(err)
	}

	srvr, err := New(HTTPAuthHtpasswd(htpasswd), Logger(testLogger()))
	if err != nil {
		t.Fatal(err)
	}
	handler := srvr.basicAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Empty username and password.
	req := httptest.NewRequest("PUT", "/file.txt", nil)
	req.Header.Set("Authorization", "Basic "+basicAuthEncode(":"))
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("empty credentials: status %d, want 401", w.Code)
	}

	// The right password still works.
	req = httptest.NewRequest("PUT", "/file.txt", nil)
	req.SetBasicAuth("bob", "s3cret")
	w = httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("correct credentials: status %d, want 200", w.Code)
	}

	// A wrong password is still rejected.
	req = httptest.NewRequest("PUT", "/file.txt", nil)
	req.SetBasicAuth("bob", "wrong")
	w = httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong credentials: status %d, want 401", w.Code)
	}
}

// With credentials configured, empty credentials must not match either.
func TestBasicAuthConfiguredCredentials(t *testing.T) {
	srvr, err := New(HTTPAuthCredentials("admin", "pw"), Logger(testLogger()))
	if err != nil {
		t.Fatal(err)
	}
	handler := srvr.basicAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("PUT", "/file.txt", nil)
	req.Header.Set("Authorization", "Basic "+basicAuthEncode(":"))
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("empty credentials: status %d, want 401", w.Code)
	}

	req = httptest.NewRequest("PUT", "/file.txt", nil)
	req.SetBasicAuth("admin", "pw")
	w = httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("correct credentials: status %d, want 200", w.Code)
	}
}

// The auth IP whitelist must not be bypassable with a spoofed forwarding
// header when the server is not configured to trust a proxy.
func TestBasicAuthIPWhitelistIgnoresSpoofedHeaders(t *testing.T) {
	srvr, err := New(
		HTTPAuthCredentials("admin", "pw"),
		HTTPAUTHFilterOptions(IPFilterOptions{
			AllowedIPs:     []string{"203.0.113.7"},
			BlockByDefault: true,
		}),
		Logger(testLogger()),
	)
	if err != nil {
		t.Fatal(err)
	}
	handler := srvr.basicAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Spoofed X-Forwarded-For / X-Real-Ip from a non-whitelisted client.
	req := httptest.NewRequest("PUT", "/file.txt", nil)
	req.RemoteAddr = "198.51.100.4:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Real-Ip", "203.0.113.7")
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("spoofed headers: status %d, want 401", w.Code)
	}

	// With the proxy trusted, the forwarded IP is honored.
	srvrTrusted, err := New(
		HTTPAuthCredentials("admin", "pw"),
		HTTPAUTHFilterOptions(IPFilterOptions{
			AllowedIPs:     []string{"203.0.113.7"},
			BlockByDefault: true,
			TrustProxy:     true,
		}),
		Logger(testLogger()),
	)
	if err != nil {
		t.Fatal(err)
	}
	handlerTrusted := srvrTrusted.basicAuthHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req = httptest.NewRequest("PUT", "/file.txt", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	w = httptest.NewRecorder()
	handlerTrusted(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("trusted proxy: status %d, want 200", w.Code)
	}
}

// --- IP filter middleware ---

func TestIPFilterIgnoresSpoofedHeaders(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for _, tc := range []struct {
		name       string
		trustProxy bool
		wantCode   int
	}{
		{"spoofed headers untrusted", false, http.StatusForbidden},
		{"spoofed headers trusted", true, http.StatusOK},
	} {
		filter := WrapIPFilter(ok, &IPFilterOptions{
			AllowedIPs:     []string{"203.0.113.7"},
			BlockByDefault: true,
			TrustProxy:     tc.trustProxy,
		})

		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "198.51.100.4:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("X-Real-Ip", "203.0.113.7")
		w := httptest.NewRecorder()
		filter.ServeHTTP(w, req)

		if w.Code != tc.wantCode {
			t.Fatalf("%s: status %d, want %d", tc.name, w.Code, tc.wantCode)
		}
	}
}

// --- preview matcher ---

func TestPreviewMatcher(t *testing.T) {
	srvr, err := New(Logger(testLogger()))
	if err != nil {
		t.Fatal(err)
	}

	html := "text/html"
	for _, tc := range []struct {
		name    string
		accept  string
		referer string
		url     string
		want    bool
	}{
		{"browser without referer", html, "", "/tok/file.txt", true},
		{"non-html accept", "*/*", "", "/tok/file.txt", false},
		// A malformed referer used to call logger.Fatal and take the whole
		// server down; it must simply not match the preview.
		{"malformed referer", html, "http://[::1", "/tok/file.txt", false},
		{"same-path referer", html, "http://example.com/tok/file.txt", "/tok/file.txt", false},
		{"foreign referer", html, "http://evil.example.com/x", "/tok/file.txt", true},
		{"same path with lang switch", html, "http://example.com/tok/file.txt", "/tok/file.txt?lang=fr", true},
	} {
		req := httptest.NewRequest("GET", tc.url, nil)
		if tc.accept != "" {
			req.Header.Set("Accept", tc.accept)
		}
		if tc.referer != "" {
			req.Header.Set("Referer", tc.referer)
		}

		if got := srvr.previewMatcher(req); got != tc.want {
			t.Fatalf("%s: previewMatcher = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// --- inline content handling ---

// Inline SVG used to be served as-is: SVG documents can carry scripts that
// run in the site's origin. They must be served as attachments.
func TestInlineSVGIsAttachment(t *testing.T) {
	srvr, st := newLimitTestServer(t)
	putTestFile(t, st, "evil.svg", []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"))
	putTestMetadata(t, st, "evil.svg", metadata{ContentType: "image/svg+xml", MaxDownloads: -1})

	req := httptest.NewRequest("GET", "/inline/tok/evil.svg", nil)
	req = mux.SetURLVars(req, map[string]string{"action": "inline", "token": "tok", "filename": "evil.svg"})
	w := httptest.NewRecorder()
	srvr.getHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", w.Code)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
		t.Fatalf("Content-Disposition = %q, want attachment", cd)
	}
}

// The same must hold for a decrypted SVG: the disposition is decided on the
// content type the response actually carries.
func TestInlineDecryptedSVGIsAttachment(t *testing.T) {
	srvr, st := newLimitTestServer(t)

	encrypted, err := attachEncryptionReader(io.NopCloser(bytes.NewReader([]byte("<svg></svg>"))), "pw")
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := io.ReadAll(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	putTestFile(t, st, "evil.svg", ciphertext)
	putTestMetadata(t, st, "evil.svg", metadata{
		ContentType:          "text/plain; charset=utf-8",
		MaxDownloads:         -1,
		Encrypted:            true,
		DecryptedContentType: "image/svg+xml",
	})

	req := httptest.NewRequest("GET", "/inline/tok/evil.svg", nil)
	req.Header.Set("X-Decrypt-Password", "pw")
	req = mux.SetURLVars(req, map[string]string{"action": "inline", "token": "tok", "filename": "evil.svg"})
	w := httptest.NewRecorder()
	srvr.getHandler(w, req)

	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
		t.Fatalf("Content-Disposition = %q, want attachment", cd)
	}
}

// Inline HTML stays inline but is sanitized.
func TestInlineHTMLIsSanitized(t *testing.T) {
	srvr, st := newLimitTestServer(t)
	putTestFile(t, st, "page.html", []byte("<p>hello</p><script>alert(1)</script>"))
	putTestMetadata(t, st, "page.html", metadata{ContentType: "text/html", MaxDownloads: -1})

	req := httptest.NewRequest("GET", "/inline/tok/page.html", nil)
	req = mux.SetURLVars(req, map[string]string{"action": "inline", "token": "tok", "filename": "page.html"})
	w := httptest.NewRecorder()
	srvr.getHandler(w, req)

	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "inline") {
		t.Fatalf("Content-Disposition = %q, want inline", cd)
	}
	if body := w.Body.String(); strings.Contains(body, "<script") {
		t.Fatalf("body still contains a script tag: %q", body)
	}
}

// The filename in Content-Disposition comes from the request URL and must
// not be able to end the quoted string and inject parameters.
func TestContentDispositionFilenameEscaped(t *testing.T) {
	srvr, st := newLimitTestServer(t)
	putTestFile(t, st, `ev"il.txt`, []byte("hello"))
	putTestMetadata(t, st, `ev"il.txt`, metadata{ContentType: "text/plain", MaxDownloads: -1})

	req := httptest.NewRequest("GET", "/tok/ev\"il.txt", nil)
	req = mux.SetURLVars(req, map[string]string{"token": "tok", "filename": `ev"il.txt`})
	w := httptest.NewRecorder()
	srvr.getHandler(w, req)

	want := `attachment; filename="ev_il.txt"`
	if cd := w.Header().Get("Content-Disposition"); cd != want {
		t.Fatalf("Content-Disposition = %q, want %q", cd, want)
	}
}

func TestDispositionFilename(t *testing.T) {
	if got := dispositionFilename("a\"b\\c\n\x01d.txt"); got != "a_b_cd.txt" {
		t.Fatalf("dispositionFilename = %q, want %q", got, "a_b_cd.txt")
	}
}

// --- upload size limits ---

// The max upload size used to be checked only after the whole body had been
// copied to disk, so an oversized upload could fill the temp directory.
func TestPutHandlerEnforcesMaxUploadSize(t *testing.T) {
	srvr, err := New(
		UseStorage(mustLocalStorage(t)),
		Logger(testLogger()),
		MaxUploadSize(1), // 1 KB
	)
	if err != nil {
		t.Fatal(err)
	}

	// Over the limit, streamed (chunked, no Content-Length).
	req := httptest.NewRequest("PUT", "/tok/big.txt", bytes.NewReader(bytes.Repeat([]byte("a"), 2*1024)))
	req = mux.SetURLVars(req, map[string]string{"filename": "big.txt"})
	w := httptest.NewRecorder()
	srvr.putHandler(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload: status %d, want 413", w.Code)
	}

	// Over the limit, with a declared Content-Length.
	req = httptest.NewRequest("PUT", "/tok/big.txt", bytes.NewReader(bytes.Repeat([]byte("a"), 2*1024)))
	req.ContentLength = 2 * 1024
	req = mux.SetURLVars(req, map[string]string{"filename": "big.txt"})
	w = httptest.NewRecorder()
	srvr.putHandler(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload with Content-Length: status %d, want 413", w.Code)
	}

	// Exactly at the limit is accepted.
	req = httptest.NewRequest("PUT", "/tok/ok.txt", bytes.NewReader(bytes.Repeat([]byte("a"), 1024)))
	req = mux.SetURLVars(req, map[string]string{"filename": "ok.txt"})
	w = httptest.NewRecorder()
	srvr.putHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("upload at the limit: status %d, want 200", w.Code)
	}
}

func TestPostHandlerEnforcesMaxUploadSize(t *testing.T) {
	srvr, err := New(
		UseStorage(mustLocalStorage(t)),
		Logger(testLogger()),
		MaxUploadSize(1), // 1 KB
	)
	if err != nil {
		t.Fatal(err)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "big.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(bytes.Repeat([]byte("a"), 2*1024)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("POST", "/", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	w := httptest.NewRecorder()
	srvr.postHandler(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized multipart upload: status %d, want 413", w.Code)
	}
}

// The ClamAV scan endpoint had no size limit at all.
func TestScanHandlerEnforcesMaxUploadSize(t *testing.T) {
	srvr, err := New(
		UseStorage(mustLocalStorage(t)),
		Logger(testLogger()),
		MaxUploadSize(1), // 1 KB
	)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("PUT", "/tok/big.txt", bytes.NewReader(bytes.Repeat([]byte("a"), 2*1024)))
	req = mux.SetURLVars(req, map[string]string{"filename": "big.txt"})
	w := httptest.NewRecorder()
	srvr.scanHandler(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized scan upload: status %d, want 413", w.Code)
	}
}

// --- response hardening ---

func TestNosniffHeader(t *testing.T) {
	h := LoveHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	h(w, req)

	if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

// --- deletion token ---

func TestDeleteHandlerToken(t *testing.T) {
	srvr, st := newLimitTestServer(t)
	putTestFile(t, st, "a.txt", []byte("hello"))
	putTestMetadata(t, st, "a.txt", metadata{
		ContentType:   "text/plain",
		MaxDownloads:  -1,
		DeletionToken: "del-token-123",
	})

	// Wrong token: 404, file stays.
	req := httptest.NewRequest("DELETE", "/tok/a.txt/wrong", nil)
	req = mux.SetURLVars(req, map[string]string{"token": "tok", "filename": "a.txt", "deletionToken": "wrong"})
	w := httptest.NewRecorder()
	srvr.deleteHandler(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("wrong deletion token: status %d, want 404", w.Code)
	}
	if _, _, err := st.Get(req.Context(), "tok", "a.txt", nil); err != nil {
		t.Fatalf("file deleted with a wrong token: %s", err)
	}

	// Right token: the file is deleted.
	req = httptest.NewRequest("DELETE", "/tok/a.txt/del-token-123", nil)
	req = mux.SetURLVars(req, map[string]string{"token": "tok", "filename": "a.txt", "deletionToken": "del-token-123"})
	w = httptest.NewRecorder()
	srvr.deleteHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("right deletion token: status %d, want 200", w.Code)
	}
}
