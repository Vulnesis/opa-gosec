# opa-gosec

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/Vulnesis/opa-gosec)

OPA/Rego rules for the [Vulnesis CLI](https://github.com/Vulnesis/cli) SAST engine — a clean-room, text-pattern-based implementation of [gosec](https://github.com/securego/gosec) security checks.

Each rule is an independent `.rego` file under `rules/` that is auto-discovered by the CLI. Rules receive `input.file_contents` (a `map[string]string` of filepath → content) and emit a `findings` set.

## Usage

```bash
vulnetix sast --rule Vulnesis/opa-gosec /path/to/go/project
```

Disable built-in rules and run only these:

```bash
vulnetix sast --rule Vulnesis/opa-gosec --disable-default-rules /path/to/go/project
```

## Rules

| Rule ID | File | Severity | CWE | Description |
|---------|------|----------|-----|-------------|
| GOSEC-G101 | g101.rego | critical | CWE-798 | Hardcoded credentials |
| GOSEC-G102 | g102.rego | medium | CWE-200 | Bind to all interfaces (listen call or server address with a whole 0.0.0.0 or ":port" literal) |
| GOSEC-G103 | g103.rego | low | CWE-242 | Use of unsafe block (unsafe.Pointer and unsafe functions in code, not the import) |
| GOSEC-G104 | g104.rego | medium | CWE-703 | Errors unhandled (bare call statements to known error-returning functions, and Close/Flush/Shutdown/Rollback on a receiver of a visible stdlib type) |
| GOSEC-G106 | g106.rego | high | CWE-322 | SSH InsecureIgnoreHostKey |
| GOSEC-G107 | g107.rego | critical | CWE-88 | URL provided to HTTP request as taint input |
| GOSEC-G108 | g108.rego | low | CWE-200 | Profiling endpoint (pprof) enabled |
| GOSEC-G109 | g109.rego | low | CWE-190 | strconv.Atoi converted to int32/int16 |
| GOSEC-G110 | g110.rego | low | CWE-409 | Decompression bomb via io.Copy |
| GOSEC-G111 | g111.rego | low | CWE-22 | Traversable file server path |
| GOSEC-G112 | g112.rego | medium | CWE-400 | ReadHeaderTimeout not configured (slowloris) |
| GOSEC-G114 | g114.rego | medium | CWE-676 | HTTP serve without timeout |
| GOSEC-G115 | g115.rego | low | CWE-190 | Integer overflow in type conversion (unless the code shows a float, a bit reinterpretation, a deliberate truncation or a bound) |
| GOSEC-G116 | g116.rego | medium | CWE-838 | Trojan Source bidirectional control characters |
| GOSEC-G117 | g117.rego | low | CWE-499 | Sensitive struct field exposed via JSON, YAML, XML or TOML (string or byte field whose name or key denotes a secret) |
| GOSEC-G118 | g118.rego | low | CWE-400 | Goroutine uses context.Background()/TODO() while the caller's context is in scope |
| GOSEC-G119 | g119.rego | low | CWE-200 | Unsafe redirect with user-controlled URL |
| GOSEC-G120 | g120.rego | low | CWE-400 | ParseMultipartForm without size limit |
| GOSEC-G121 | g121.rego | low | CWE-346 | CORS AllowAll / wildcard origin |
| GOSEC-G122 | g122.rego | medium | CWE-367 | Symlink TOCTOU: filesystem sink on the walked path inside a Walk/WalkDir callback |
| GOSEC-G123 | g123.rego | high | CWE-295 | TLS session ticket key reuse |
| GOSEC-G124 | g124.rego | low | CWE-614 | Insecure cookie (no Secure/HttpOnly) |
| GOSEC-G201 | g201.rego | critical | CWE-89 | SQL query formatted with Sprintf (SQL keywords in the format literal) |
| GOSEC-G202 | g202.rego | critical | CWE-89 | SQL query built with string concatenation (SQL keywords in a concatenated literal) |
| GOSEC-G203 | g203.rego | critical | CWE-79 | Unescaped data in HTML template |
| GOSEC-G204 | g204.rego | critical | CWE-78 | Command execution via subprocess |
| GOSEC-G301 | g301.rego | medium | CWE-276 | Directory created with excessive permissions |
| GOSEC-G302 | g302.rego | medium | CWE-276 | File created with excessive permissions |
| GOSEC-G303 | g303.rego | medium | CWE-377 | Predictable tempfile path (os.Create/WriteFile under /tmp, /var/tmp, /dev/shm or os.TempDir(); os.CreateTemp is never reported) |
| GOSEC-G304 | g304.rego | high | CWE-22 | File path provided as taint input (variable, joined or concatenated path not cleaned) |
| GOSEC-G305 | g305.rego | high | CWE-22 | File traversal in archive extraction |
| GOSEC-G306 | g306.rego | medium | CWE-276 | File write with insecure permissions |
| GOSEC-G401 | g401.rego | high | CWE-328 | Use of weak hash (MD5/SHA1) |
| GOSEC-G402 | g402.rego | medium | CWE-295 | Bad TLS configuration |
| GOSEC-G403 | g403.rego | medium | CWE-310 | Weak RSA key length (< 2048 bits) |
| GOSEC-G404 | g404.rego | medium | CWE-338 | Weak/insecure PRNG (math/rand) |
| GOSEC-G405 | g405.rego | high | CWE-327 | Weak cipher (DES/3DES/RC4) |
| GOSEC-G406 | g406.rego | high | CWE-328 | Deprecated hash (MD4/RIPEMD160) |
| GOSEC-G407 | g407.rego | high | CWE-1204 | Hardcoded IV/nonce |
| GOSEC-G408 | g408.rego | high | CWE-287 | SSH HostKeyCallback nil or PublicKeyCallback |
| GOSEC-G501 | g501.rego | critical | CWE-327 | Import of crypto/md5 |
| GOSEC-G502 | g502.rego | critical | CWE-327 | Import of crypto/des |
| GOSEC-G503 | g503.rego | critical | CWE-327 | Import of crypto/rc4 |
| GOSEC-G504 | g504.rego | critical | CWE-327 | Import of net/http/cgi |
| GOSEC-G505 | g505.rego | critical | CWE-327 | Import of crypto/sha1 |
| GOSEC-G506 | g506.rego | critical | CWE-327 | Import of golang.org/x/crypto/md4 |
| GOSEC-G507 | g507.rego | critical | CWE-327 | Import of golang.org/x/crypto/ripemd160 |
| GOSEC-G601 | g601.rego | low | CWE-118 | Implicit memory aliasing in range loop (modules below Go 1.22 only) |
| GOSEC-G602 | g602.rego | low | CWE-118 | Slice bounds out of range (s[i+N] in a range loop over s, constant index past make size) |
| GOSEC-G701 | g701.rego | critical | CWE-89 | SQL injection (taint analysis, same handler function) |
| GOSEC-G702 | g702.rego | critical | CWE-78 | Command injection (taint analysis) |
| GOSEC-G703 | g703.rego | critical | CWE-22 | Path traversal (taint analysis) |
| GOSEC-G704 | g704.rego | critical | CWE-918 | SSRF (taint analysis) |
| GOSEC-G705 | g705.rego | critical | CWE-79 | XSS (taint analysis, same handler function) |
| GOSEC-G706 | g706.rego | low | CWE-117 | Log injection (taint analysis) |
| GOSEC-G707 | g707.rego | low | CWE-93 | SMTP injection (taint analysis) |
| GOSEC-G708 | g708.rego | low | CWE-94 | Server-side template injection (taint analysis) |
| GOSEC-G709 | g709.rego | low | CWE-502 | Unsafe deserialization (taint analysis, request input in the same handler) |

## Input Model

Rules receive:

```json
{
  "file_contents": {
    "path/to/file.go": "package main\n..."
  },
  "file_set": {
    "path/to/file.go": true
  }
}
```

## Finding Schema

Each finding in the `findings` set:

```json
{
  "rule_id": "GOSEC-G101",
  "message": "Human-readable description",
  "artifact_uri": "path/to/file.go",
  "severity": "critical",
  "level": "error",
  "start_line": 42,
  "snippet": "  password := \"hunter2\""
}
```

## Design Notes

Rules use text-pattern matching (not AST analysis) so they work on raw Go source files without requiring a Go toolchain. This means:

- Some rules may produce false positives on commented-out code or string constants that happen to match patterns
- Taint analysis rules (G7xx) are heuristic: they check whether user-input source patterns and dangerous sink patterns both appear in the same file. GOSEC-G701, G705 and G709 require both in the same top-level function, which must handle an `*http.Request`
- Rules skip lines that begin with `//` to reduce noise from commented code
- `rules/helpers.rego` (package `vulnetix.gosec_helpers`, not a rule) holds shared text helpers. `code(line)` empties string and rune literals and drops comments, so a rule can match code only. GOSEC-G102, G103, G104, G115, G118, G122, G123, G201, G202, G303, G304, G602, G701, G705 and G709 use it, so words inside strings, regular expressions and comments ("exec", "created", "0.0.0.0/0", `25[0-5]`, "unsafe") no longer match. Import it with an alias (`import data.vulnetix.gosec_helpers as helpers`): the CLI renames the package per pack, so the default alias would not resolve
- GOSEC-G102, G103, G104, G107, G111, G114, G115, G117, G118, G122, G123, G124, G201, G202, G303, G304, G404, G601, G602, G701, G704, G705 and G709 skip `_test.go` files, as upstream gosec does unless run with `-tests`
- Every rule skips a file with the standard generated-code header (`// Code generated ... DO NOT EDIT.` before the package clause, such as `*.pb.go`): a finding there is fixed in the generator, not the file. Upstream gosec reports generated files unless run with `-exclude-generated`
- GOSEC-G104 reports only a call used as a bare statement to a function known to return an error (os file and environment functions, io.Copy and friends, Encode on a new encoder, and Close, Shutdown and Rollback methods). Close, Flush, Shutdown and Rollback are reported only when the receiver's type is visible as a standard library type whose method returns an error: an HTTP `Body`, a name declared in the file as `*os.File`, `net.Conn`, `*sql.Tx`, `*http.Server`, a bufio or tabwriter writer and the like, or assigned in the same function from `os.Open`, `net.Listen`, `db.Begin`, `&http.Server{}` and the like. A project type whose Close returns nothing is not reported (nor, unavoidably, one whose Close returns an error). A statement inside a one-line function literal (`func() { f.Close() }`) counts as a statement. Comma-ok forms (`v, ok := m[k]`, `v, ok := x.(T)`) and deferred calls are never reported, and an explicit blank assignment (`_ = f.Close()`, `v, _ := f()`) is treated as an intentional discard, which is also what upstream gosec does outside audit mode. Calls upstream allows by default (fmt.Print*, bytes.Buffer and strings.Builder writes, hash.Hash.Write, os.Unsetenv) never match
- GOSEC-G304 follows upstream: os.Open, os.OpenFile, os.ReadFile, os.Create and ioutil.ReadFile with a variable, a filepath.Join of a variable, or a concatenation, unless the variable is cleaned with filepath.Clean in the same function. Paths from calls or fields and os.Stat are not reported
- GOSEC-G201 and G202 look for SQL in the string literal itself: two upper-case keywords as whole words, one beside SQL punctuation, or a lower-case statement shape. G201 also needs a `%s`, `%v` or `%q` verb
- GOSEC-G602 cannot prove bounds as upstream's SSA analysis does, so it reports only overruns visible on the page: `s[i+N]` inside `for i := range s` with no `len(s)` check, and a constant index or bound beyond the constant size given to `make`
- GOSEC-G601 reads the go directive of the nearest `go.mod` above each file and reports only when that go.mod is in the scan input and declares a version below 1.22 (or none). A file with no visible go.mod (scan root below the module root, an input of changed files only) is not reported: upstream decides by the toolchain that runs it, and every supported toolchain is 1.22 or later
- GOSEC-G122 follows the callback passed to filepath.Walk, filepath.WalkDir or fs.WalkDir (a literal, or a function of that name in the same file), takes its body by brace depth, and reports calls that resolve the walked path again and act on its target (opening, reading, writing, listing, creating, removing, renaming, linking, truncating, or changing mode, owner or times) when their arguments name the path parameter or a variable assigned from it. Metadata reads (Stat, Lstat), calls on a link itself (Lchown, Readlink) and calls outside a callback are not reported
- GOSEC-G115 cannot see types or ranges, so it skips conversions whose safety shows in the code: math function and float results, file modes, `intN(binary.*Endian.UintN(...))`, `intN(uintN(...))` and `PutUintN(b, uintN(v))` reinterpretation, shifts, masks and remainders, and variables parsed by strconv at a bit size that fits, assigned from a masked expression or compared against a bound in the same function
- GOSEC-G117 splits the field name and its tag key into words and reports a string or byte field whose words denote a secret: password, passwd, passphrase, secret, credential; an API, private, signing, encryption or master key; or a token after access, refresh, auth, bearer, session, id, oauth, api or jwt. A last word that only describes the secret (hint, name, url, id, path and the like), a bare token (pagination, LSP progress, model output), a []string list and fields of other types do not match, and a tag of "-" omits the field

## License

Apache License 2.0. See [LICENSE](LICENSE).

These rules are a clean-room implementation. They are not derived from the gosec source code. The gosec rule identifiers and descriptions are referenced for interoperability only.
