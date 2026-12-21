# Security Audit Report — transfer.sh

| | |
|---|---|
| **Date** | 2026-12-21 |
| **Repository** | `boussou/transfer.sh` (fork of `dutchcoders/transfer.sh`), branch `main` @ `ab40347` |
| **Scope** | Go server code (`server/`, `cmd/`), web templates, Dockerfile, k8s manifests, CI workflows, Go module dependencies |
| **Method** | Manual code review + dynamic verification (live-server smoke tests) + tooling: `go vet`, `gofmt`, `errcheck`, `go test -race`, `govulncheck` |
| **Result** | **13 vulnerabilities/hardening gaps fixed in code**, 6 dependency vulnerabilities fixed by upgrade, 23 regression tests added. All checks green after fixes. |

---

## 1. Executive summary

The scan found **two authentication/access-control bypasses**, **one unauthenticated remote
denial-of-service**, **one stored-XSS vector**, **a disk-exhaustion DoS**, **a panic-on-request
bug**, **weak/predictable access tokens with a data race**, and **6 known vulnerabilities in a
direct dependency**. All were fixed and verified against a live instance of the server. A small
number of lower-impact issues were hardened defensively (header injection, pprof exposure,
container running as root, timing-unsafe comparisons, missing `nosniff`).

No fix changes the intended behavior of the service for correctly-configured deployments; the
one intentional behavior change (IP forwarding headers no longer trusted by default) is
documented in §5 with an opt-in flag.

---

## 2. Findings summary

| # | Severity | Finding | File(s) | Status |
|---|----------|---------|---------|--------|
| 1 | **High** | Basic-auth bypass with empty credentials (htpasswd-only deployments) | `server/handlers.go` | Fixed |
| 2 | **High** | IP whitelist/blacklist bypass via spoofed `X-Forwarded-For` / `X-Real-Ip` | `server/ip_filter.go`, `server/handlers.go`, `cmd/cmd.go` | Fixed |
| 3 | **High** | Unauthenticated remote DoS: `logger.Fatal` on malformed `Referer` | `server/server.go` | Fixed |
| 4 | **High** | Stored XSS via inline SVG (also through encrypted files) | `server/handlers.go` | Fixed |
| 5 | **High** | Upload size limit enforced only after full body copy → disk-exhaustion DoS; scan endpoints unlimited | `server/handlers.go`, `server/clamav.go`, `server/virustotal.go` | Fixed |
| 6 | **High** | Access tokens: non-cryptographic PRNG, data race, off-by-one alphabet | `server/token.go`, `server/server.go` | Fixed |
| 7 | Medium | Archive handlers: panic on malformed keys; `..`/backslash path traversal | `server/handlers.go` | Fixed |
| 8 | Medium | `Content-Disposition` header injection via filename | `server/handlers.go` | Fixed |
| 9 | Medium | pprof profiler bound to all interfaces, `--profile-listener` ignored | `server/server.go` | Fixed |
| 10 | Medium | VirusTotal handler nil-deref (missing `return`s); scan endpoints unauthenticated | `server/virustotal.go`, `server/server.go` | Fixed |
| 11 | Medium | `url.Parse` failure → nil URL panic in preview handler | `server/handlers.go` | Fixed |
| 12 | Low | Timing-unsafe secret comparisons; missing `X-Content-Type-Options: nosniff` | `server/handlers.go` | Fixed |
| 13 | Low | Docker container runs as root by default; version string always empty | `Dockerfile` | Fixed |
| 14 | **High (deps)** | 6 known vulnerabilities in `golang.org/x/net@v0.58.0` (HTTP/2 + IDNA) | `go.mod`, `go.sum` | Fixed (upgraded to v0.65.0) |

---

## 3. Detailed findings

### 3.1 Basic-auth bypass with empty credentials — HIGH

**Location:** `server/handlers.go`, `basicAuthHandler`

**Description:** When the server is configured with only an htpasswd file
(`--http-auth-htpasswd`), the fields `authUser` and `authPass` are both the empty string. The
authorization check compared the supplied Basic credentials against those fields directly:

```go
if !authorized && username == s.authUser && password == s.authPass {
    authorized = true
}
```

A client sending `Authorization: Basic <base64(":")>` (empty username, empty password) therefore
matched `"" == "" && "" == ""` and was **authorized without knowing any password** — a complete
authentication bypass for uploads on htpasswd-only deployments. The same applies to any
deployment where `authPass` happens to be empty.

**Fix:** Empty configured credentials can never match; comparisons are constant-time:

```go
if !authorized && s.authUser != "" && s.authPass != "" &&
    subtle.ConstantTimeCompare([]byte(username), []byte(s.authUser)) == 1 &&
    subtle.ConstantTimeCompare([]byte(password), []byte(s.authPass)) == 1 {
    authorized = true
}
```

**Verification:** Regression test `TestBasicAuthEmptyCredentialsRejected`; live server with
htpasswd auth: no creds → 401, empty creds → 401, wrong creds → 401, correct creds → 200.

---

### 3.2 IP-filter bypass via spoofed forwarding headers — HIGH

**Location:** `server/ip_filter.go` (middleware), `server/handlers.go` (`basicAuthHandler` IP
whitelist), `cmd/cmd.go`

**Description:** Client IP resolution used `realip.FromRequest(r)`, which trusts the
`X-Forwarded-For` / `X-Real-Ip` headers **unconditionally**. Any client connecting directly to
the server could set those headers to a whitelisted address and bypass:

- `--ip-whitelist` / `--ip-blacklist` (the whole IP filter middleware), and
- `--http-auth-ip-whitelist` (the "skip auth challenge from these IPs" feature).

The `IPFilterOptions.TrustProxy` field existed but was never read anywhere — the opt-in for
proxy trust was dead code.

**Fix:** New `remoteIPForRequest(r, trustProxy)` uses the connection's `RemoteAddr` by default
and only consults the forwarding headers when `TrustProxy` is set. Wired through both the IP
filter middleware and the basic-auth IP whitelist, and exposed as a new CLI flag
`--trust-proxy` / env `TRUST_PROXY` (documented in the README).

> **Behavior change:** deployments behind a reverse proxy that previously relied on
> `X-Forwarded-For` being trusted implicitly must now set `--trust-proxy`. This is the intended
> secure default; the flag preserves the old functionality explicitly.

**Verification:** Regression tests `TestIPFilterIgnoresSpoofedHeaders`,
`TestBasicAuthIPWhitelistIgnoresSpoofedHeaders`; live server with `--ip-whitelist 203.0.113.7`:
spoofed `X-Forwarded-For`/`X-Real-Ip` → 403; with `--trust-proxy` the forwarded IP is honored →
200, other IPs still 403.

---

### 3.3 Unauthenticated remote DoS via malformed `Referer` — HIGH

**Location:** `server/server.go`, preview route `MatcherFunc` (extracted to
`previewMatcher` in `server/handlers.go`)

**Description:** The preview route matcher parsed the attacker-controlled `Referer` header and
called `s.logger.Fatal(err)` when parsing failed:

```go
u, err := url.Parse(r.Referer())
if err != nil {
    s.logger.Fatal(err)   // os.Exit(1) — kills the whole server
    return
}
```

`url.Parse` fails on inputs such as `http://[::1` (missing `]`), which is a valid HTTP header
value, so any unauthenticated visitor could shut the server down with one request.

**Fix:** The matcher logic moved to `previewMatcher`; a malformed Referer is treated as "not a
preview" (the request falls through to the download handler) and is never fatal.

**Verification:** Regression test `TestPreviewMatcher` (includes the `http://[::1` case); live
server survives the request and answers it via the download handler (200), preview routing for
normal requests unchanged (no-referer browser → preview page; same-path referer → download;
foreign referer → preview).

---

### 3.4 Stored XSS via inline SVG — HIGH

**Location:** `server/handlers.go`, `getHandler`

**Description:** The `/inline/{token}/{filename}` route serves files with
`Content-Disposition: inline`. XSS-capable content types (HTML, XML, …) are run through
bluemonday's UGCPolicy, but **SVG was not covered** by `canContainsXSS`, so an uploaded
`evil.svg` (containing `<script>` or event-handler attributes) was served verbatim as
`image/svg+xml`. Navigating to it directly executes the script **in the site's origin** —
session phishing, credential theft, actions as the victim.

A second defect compounded this: the disposition/content-type decision was made *before* the
encrypted-file content-type override, so an SVG uploaded with `X-Encrypt-Password` (metadata
content type forced to `text/plain`, original type kept in `DecryptedContentType`) was still
served inline as SVG after decryption.

**Fix:** The disposition is now decided on the **final** content type (after decryption
override), and inline requests for any content type containing `svg` get
`Content-Disposition: attachment` instead. (An HTML sanitizer does not reliably neutralize SVG;
forcing a download is the safe choice. SVGs shown via `<img>` on preview pages remain safe —
scripting is disabled in that context.)

**Verification:** Regression tests `TestInlineSVGIsAttachment`,
`TestInlineDecryptedSVGIsAttachment`, `TestInlineHTMLIsSanitized` (HTML stays inline but is
sanitized); live server: `GET /inline/<tok>/evil.svg` → `Content-Disposition: attachment`.

---

### 3.5 Upload size limit enforced too late → disk-exhaustion DoS — HIGH

**Location:** `server/handlers.go` (`putHandler`, `postHandler`), `server/clamav.go`
(`scanHandler`), `server/virustotal.go` (`virusTotalHandler`)

**Description:** `maxUploadSize` was checked **after** `io.Copy(file, r.Body)` had already
written the entire request body to the temp directory (and for chunked uploads the declared
`Content-Length` check didn't apply at all). An unauthenticated attacker could fill the disk
with oversized uploads. The ClamAV scan and VirusTotal endpoints had **no size limit whatsoever**
and streamed the body straight through.

**Fix:** When a limit is configured, `r.Body` is wrapped in `http.MaxBytesReader` **before** any
read; the copy/parse/Put errors are inspected with `errors.As(*http.MaxBytesError)` and answered
with **413 Request Entity Too Large**. The limit now applies to `PUT` uploads, multipart
`POST` uploads, the ClamAV scan endpoint and the VirusTotal endpoint. Uploads exactly at the
limit still succeed.

**Verification:** Regression tests `TestPutHandlerEnforcesMaxUploadSize` (streamed + declared
Content-Length + at-limit), `TestPostHandlerEnforcesMaxUploadSize`,
`TestScanHandlerEnforcesMaxUploadSize`; live server with `--max-upload-size 10` (KB): 20 KB
upload → 413, service unaffected.

---

### 3.6 Weak, racy, predictable access tokens — HIGH

**Location:** `server/token.go`, `server/server.go`

**Description:** Upload tokens and deletion tokens (which guard access to and deletion of every
file) were generated from a package-level `*rand.Rand`:

```go
x := theRand.Intn(len(SYMBOLS) - 1)
```

Three defects:

1. **Off-by-one:** `len(SYMBOLS) - 1` excluded the last symbol (`Z`) from every token — a
   reduced alphabet.
2. **Data race:** `math/rand` sources are documented as *not safe for concurrent use*; the
   shared `theRand` was used from every handler goroutine (confirmed by `go test -race` before
   the fix removed it).
3. **Not cryptographic:** `math/rand` is predictable from its state; upload/deletion tokens are
   access-control secrets.

**Fix:** `token()` now reads from `crypto/rand` with rejection sampling (bytes ≥ 248 are redrawn
so all 62 symbols are uniform), is goroutine-safe by construction, and covers the full
alphabet. The shared `theRand` and its seeding `init()` were removed.

**Verification:** Regression tests `TestTokenUsesFullAlphabet` (asserts `Z` and `0` occur),
`TestTokenCharsetLengthAndUniqueness`, `TestTokenEdgeLengths`, `TestTokenConcurrent` (8
goroutines × 200 tokens, run under `-race`).

---

### 3.7 Archive handlers: panic + path traversal — MEDIUM

**Location:** `server/handlers.go` (`zipHandler`, `tarHandler`, `tarGzHandler`)

**Description:** The `/{files:.*}.zip|tar|tar.gz` handlers parsed the comma-separated key list
with unchecked indexing:

```go
token := strings.Split(key, "/")[0]
filename := strings.Split(key, "/")[1]   // panics when key has no "/"
```

- **Panic:** a request such as `GET /(foo).zip` (no slash in the key) panicked with *index out
  of range* on every request — recoverable via the panic middleware, but a per-request crash
  vector and log-spam DoS.
- **Traversal:** `..` segments were accepted. gorilla/mux cleans decoded dot-segments with a 301,
  but `resolveKey` converts backslashes to `/` *after* that cleaning, so keys like
  `tok\..\..\etc\passwd` reached the handler with `..` segments; on the local storage backend
  `filepath.Join(basedir, token, filename)` would then escape the token directory (exploitation
  further gated by the metadata lookup, but the primitive existed; `tarHandler` used the
  filename completely unsanitized).

**Fix:** New `parseArchiveKeys` validates every key: exactly two non-empty segments, no `.` or
`..` segment, sanitized filename; invalid lists → **400 Invalid file list.** Valid keys (including
backslash-separated ones) behave exactly as before.

**Verification:** Regression tests `TestParseArchiveKeysValid`, `TestParseArchiveKeysInvalid`
(10 malformed shapes), `TestArchiveHandlersRejectMalformedKeys` (all three handlers),
`TestArchiveHandlerValidKey`; live server: `/(foo).zip` → 400, backslash traversal → 400,
`/(tok\file).zip` → 200.

---

### 3.8 Content-Disposition header injection — MEDIUM

**Location:** `server/handlers.go` (`getHandler`)

**Description:** The downloaded filename came from the URL path and was embedded raw in the
quoted `filename=` parameter. A filename containing `"` could terminate the quoted string and
inject additional disposition parameters (or, with control characters, corrupt/smuggle the
response).

**Fix:** `dispositionFilename` strips control characters and replaces `"` and `\` with `_`
before embedding.

**Verification:** `TestDispositionFilename`, `TestContentDispositionFilenameEscaped`
(filename `ev"il.txt` → `attachment; filename="ev_il.txt"`).

---

### 3.9 pprof profiler exposed on all interfaces — MEDIUM

**Location:** `server/server.go` (`Run`)

**Description:** With `--profiler` enabled, the pprof endpoints were served on `:6060` —
**all interfaces** — ignoring the configured `--profile-listener` (the option was dead code).
pprof exposes heap dumps (which can contain secrets in memory), goroutine stacks, and is a
DoS amplifier.

**Fix:** Defaults to `127.0.0.1:6060` and honors `ProfileListenerString` when set (operators
who need remote profiling set `--profile-listener :6060` / `0.0.0.0:6060`; the CLI usage text
and README were updated).

---

### 3.10 VirusTotal handler nil-deref + unauthenticated scan endpoints — MEDIUM

**Location:** `server/virustotal.go`, `server/server.go`

**Description:**

- `virusTotalHandler` called `http.Error(...)` **without `return`** after both
  `NewVirusTotal` and `Scan` failures — on error it continued with a nil client/result,
  panicking (nil dereference) and writing the response twice. Internal error strings were also
  echoed to the client.
- The `/{filename}/virustotal` and `/{filename}/scan` PUT routes were **not** behind
  basic auth, unlike uploads: any anonymous visitor could consume the server's VirusTotal API
  quota or load its ClamAV daemon — even on deployments that configured auth for uploads.

**Fix:** Proper `return`s, errors logged server-side with generic client messages, body size
limit applied (§3.5), and both routes wrapped in `basicAuthHandler` (a no-op when no auth is
configured, so existing anonymous deployments are unaffected).

---

### 3.11 Preview handler nil-URL panic — MEDIUM

**Location:** `server/handlers.go` (`previewHandler`)

**Description:** The QR-code/download URLs were built with `url.Parse(path.Join(proxyPath,
token, filename))` and the error ignored. Tokens/filenames come from the request URL and can
contain anything that makes `url.Parse` fail (e.g. a bare `%`), producing a nil `*url.URL`
that then panicked inside `ResolveReference`.

**Fix:** URLs are constructed directly as `&url.URL{Path: ...}` — no parse, no failure mode.

---

### 3.12 Timing-unsafe comparisons & missing `nosniff` — LOW

**Location:** `server/handlers.go`

- Deletion-token check and Basic-auth credential check now use `crypto/subtle.ConstantTimeCompare`.
- `LoveHandler` sets `X-Content-Type-Options: nosniff` on every response (uploaded files are
  served with their uploaded content type; sniffing is now forbidden).

---

### 3.13 Docker image ran as root — LOW

**Location:** `Dockerfile`

**Description:** `ARG RUNAS` defaulted to empty, so `USER ${RUNAS}` left the container running
as **root**; additionally `git describe --tags` ran in a build context that excludes `.git`
(`.dockerignore`), so the version string was always empty (the CI workflow already passed
`--build-arg VERSION`, which the Dockerfile never consumed).

**Fix:** `RUNAS=transfersh` (UID/GID 5000, matching the k8s chart's `runAsUser`) is the default
in both stages; `ARG VERSION` with a `git describe` fallback. The `-noroot` image tag variants
in the CI workflow keep working unchanged.

---

## 4. Dependency vulnerabilities (govulncheck)

`govulncheck ./...` reported **6 vulnerabilities**, all in `golang.org/x/net@v0.58.0`:

| ID | Description | Fixed in |
|----|-------------|----------|
| GO-2026-7051 | Excessive CPU consumption in IDNA processing (`getURL` runs `idna.ToUnicode` on the attacker-controlled `Host` header — directly reachable) | v0.64.0 |
| GO-2026-6617 | HTTP/2 server crash due to HPACK encoder race | v0.60.0 |
| GO-2026-6612 | Double flow-control refund on HTTP/2 server streams | v0.60.0 |
| GO-2026-6611 | Excessive CPU from repeated initial window changes | v0.60.0 |
| GO-2026-6610 | HTTP/2 transport accepts malformed framing-related headers | v0.60.0 |
| GO-2026-6603 | HTTP/2 server memory exhaustion due to Trailer headers | v0.60.0 |

**Fix:** `golang.org/x/net` upgraded **v0.58.0 → v0.65.0** (transitively bumping `x/crypto`
v0.55.0 → v0.61.0, `x/text` v0.41.0 → v0.45.0, `x/sync`, `x/sys`; `go mod tidy` applied).
Rescan result: **"No vulnerabilities found."** Full test suite (with `-race`) passes on the
upgraded dependencies.

---

## 5. Noted, deliberately not changed

| Observation | Why not fixed |
|---|---|
| `Host` header trusted when generating download/preview URLs (`getURL`) | Standard for apps behind reverse proxies; validating it would break legitimate proxy deployments. Forwarding headers for *IP filtering* were the security-relevant part and are now gated (§3.2). |
| Google Drive backend builds query strings with unescaped filenames (`name='%s'`) | A `'` in a filename breaks the lookup (correctness bug), but the query is scoped to the uploader's own token directory — no cross-user exposure. |
| `resolveKey` strips the leading `/` *before* trimming `proxyPath`, so proxy-path prefixes are effectively never trimmed | Pre-existing functional bug (archives behind a `proxy-path` deployment were already broken upstream); not a security issue and fixing it changes routing behavior. |
| Rate limiting (`--rate-limit`) only covers GET downloads | Design decision; extending it to uploads is a feature change, noted for follow-up. |
| Internal error strings sometimes echoed in 500 responses (outside the VT handler) | Information disclosure is minor; a global refactor of error responses was out of scope. The VT handler (most exposed) was fixed. |

---

## 6. Verification

| Check | Result |
|---|---|
| `go build ./...` | ✅ |
| `go vet ./...` | ✅ |
| `gofmt -l` | ✅ clean |
| `go test -race -count=1 ./...` | ✅ all packages pass (incl. all pre-existing tests) |
| `errcheck` (golangci-lint default linter) | ✅ clean on changed code |
| `govulncheck ./...` | ✅ "No vulnerabilities found" |
| Live smoke tests | ✅ see below |

**New regression tests:** `server/security_test.go` — 23 test functions covering every fix:
token alphabet/uniqueness/edge-lengths/concurrency, archive key validation (unit + all three
handlers), basic-auth empty-credentials bypass (htpasswd-only and configured), IP-whitelist
spoofing (filter middleware and auth whitelist, trusted and untrusted), preview matcher
(including the malformed-Referer case), inline SVG/decrypted-SVG/HTML handling, Content-Disposition
escaping, upload size limits (PUT streamed + declared, multipart POST, ClamAV scan), `nosniff`
header, deletion-token behavior.

**Live end-to-end checks** (binary built from the fixed tree, `--provider local`):

- upload → download round-trip works; valid archive `200`, malformed keys `400` (was panic),
  raw + backslash traversal `400`
- malformed `Referer` request: server stays up, request served via download handler; normal
  preview/download routing unchanged
- inline SVG → `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`
- `--max-upload-size 10`: 20 KB upload → `413`
- htpasswd auth: no/empty/wrong creds → `401`, correct → `200`, downloads remain public
- `--ip-whitelist`: spoofed `X-Forwarded-For`/`X-Real-Ip` → `403`; with `--trust-proxy` the
  forwarded IP is honored → `200`, others still `403`
- deletion with wrong token → `404`, file untouched

---

## 7. Changed files

| File | Change |
|---|---|
| `server/token.go` | crypto/rand token generation (uniform, race-free, full alphabet) |
| `server/server.go` | removed racy `theRand`; preview matcher extracted (no `Fatal`); pprof loopback default + honors flag; scan/virustotal routes behind auth |
| `server/handlers.go` | auth bypass + constant-time compares; `parseArchiveKeys`; MaxBytesReader limits; inline-SVG/encrypted-SVG disposition fix; `dispositionFilename`; `requestTooLarge`; `remoteIPForRequest` usage; `nosniff`; preview URL construction |
| `server/ip_filter.go` | `TrustProxy` wiring + `remoteIPForRequest` |
| `server/clamav.go` | scan endpoint size limit + 413 |
| `server/virustotal.go` | missing returns, generic errors, size limit |
| `cmd/cmd.go` | `--trust-proxy` flag; profiler usage text |
| `Dockerfile` | non-root default user; `VERSION` build arg |
| `README.md` | documented `trust-proxy`, profiler default |
| `go.mod`, `go.sum` | `x/net` v0.65.0 (+ transitive bumps) |
| `server/security_test.go` | **new** — 23 regression tests |

---

*Report generated 2026-12-21 (Europe/Paris). Fixes are uncommitted in the working tree on
branch `main` (base commit `ab40347`).*