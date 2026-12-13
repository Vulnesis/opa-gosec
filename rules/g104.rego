# SPDX-License-Identifier: Apache-2.0
# Detect calls whose error result is dropped by calling them as a statement.
#
# Upstream gosec reports a call used as a bare statement when the callee
# returns an error. It does not report an explicit blank assignment
# (`_ = f()`, `v, _ := f()`) unless run in audit mode, and comma-ok forms
# (`v, ok := m[k]`, `v, ok := x.(T)`) are not calls at all. Text cannot see
# return types, so this rule reports bare statements that call functions
# known to return an error: the os file and environment functions, io copy
# and write helpers, encoder Encode chains, fmt scanning, syscall and unix
# calls, and the Close, Flush, Shutdown and Rollback methods of receivers
# whose type is visible as a standard library type that returns an error
# there (an HTTP body, a name declared as *os.File, net.Conn, *sql.Tx and the
# like, or assigned from os.Open, net.Listen, db.Begin, &http.Server{} and
# the like in the same function). A project type whose Close returns nothing
# is not reported, and neither is one whose Close returns an error, which
# upstream would report. A statement inside a one-line function literal
# (`func() { f.Close() }`) counts as a statement. An explicit `_ =` is treated
# as an intentional discard. Calls upstream allows by default never match
# (fmt.Print*/Fprint*, bytes.Buffer and strings.Builder writes,
# hash.Hash.Write, os.Unsetenv), nor does a deferred call, which upstream
# does not report either. Test files and generated files are skipped;
# upstream skips test files without -tests.

package vulnetix.rules.gosec_g104

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G104",
	"name": "Errors unhandled",
	"description": "A function that returns an error is called as a bare statement, so the error is silently dropped. Unhandled errors can hide failures and lead to unexpected program states or security issues. Reported for calls known to return an error (os file and environment functions, io.Copy and friends, Encode on a new encoder, fmt scanning, syscall and unix calls) and for Close, Flush, Shutdown and Rollback on a receiver whose standard library type is visible in the file (an HTTP body, *os.File, net.Conn, *sql.Tx, *http.Server, a bufio or tabwriter writer); a project type is not reported. An explicit blank assignment such as `_ = f.Close()` is treated as an intentional discard and not reported, matching upstream gosec outside audit mode; comma-ok forms and deferred calls are never reported. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/errors.go",
	"languages": ["go"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [703],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "error-handling"],
}

# Each pattern is a whole statement: the call is the entire line of code.
_bare_calls := [
	`^\s*os\.(Remove|RemoveAll|Mkdir|MkdirAll|Chmod|Chown|Lchown|Chtimes|Link|Symlink|Rename|Truncate|WriteFile|Setenv|Chdir)\(.*\)\s*;?\s*$`,
	`^\s*io\.(Copy|CopyN|CopyBuffer|WriteString|ReadFull|ReadAtLeast)\(.*\)\s*;?\s*$`,
	`^\s*(json|xml|gob)\.NewEncoder\(.*\)\.Encode\(.*\)\s*;?\s*$`,
	`^\s*fmt\.(Sscan|Sscanf|Sscanln|Fscan|Fscanf|Fscanln|Scan|Scanf|Scanln)\(.*\)\s*;?\s*$`,
	`^\s*(syscall|unix)\.(Close|Kill|Setenv|Unsetenv|Unlink|Rmdir|Mkdir|Chmod|Chown|Fsync|Flock)\(.*\)\s*;?\s*$`,
	`^\s*mime\.AddExtensionType\(.*\)\s*;?\s*$`,
]

# A Close, Rollback or Shutdown method called as a whole statement. Group 1 is
# the receiver expression.
_method_call := `^\s*([A-Za-z_][\w.]*)\.(?:Close\(\)|Flush\(\)|Rollback\(\)|Shutdown\([^()]*\))\s*;?\s*$`

# Standard library types whose Close, Rollback or Shutdown returns an error,
# as written in a declaration (a parameter, a var or a struct field).
_error_closer_type := `(\*os\.(File|Root)|\*sql\.(DB|Tx|Conn|Stmt|Rows)|net\.(Conn|Listener|PacketConn)|\*net\.(TCPConn|UDPConn|UnixConn|IPConn|TCPListener|UnixListener)|\*tls\.Conn|\*http\.Server|io\.(Closer|ReadCloser|WriteCloser|ReadWriteCloser|PipeReader|PipeWriter)|\*io\.(PipeReader|PipeWriter)|\*zip\.(ReadCloser|Writer)|\*gzip\.(Reader|Writer)|\*zlib\.Writer|\*flate\.Writer|\*bufio\.(Writer|ReadWriter)|\*tabwriter\.Writer)\b`

# Calls that return one of those types.
_error_closer_ctor := `(os\.(Open|OpenFile|Create|CreateTemp|NewFile|OpenRoot|Pipe)|net\.(Listen|ListenPacket|ListenTCP|ListenUDP|ListenUnix|ListenUnixgram|ListenIP|Dial|DialTimeout|DialTCP|DialUDP|DialUnix|DialIP|FileConn|FileListener|FilePacketConn)|tls\.(Dial|DialWithDialer|Listen|Client|Server)|sql\.(Open|OpenDB)|zip\.(OpenReader|NewWriter)|gzip\.(NewReader|NewWriter|NewWriterLevel)|zlib\.(NewWriter|NewWriterLevel)|flate\.NewWriter|bufio\.(NewWriter|NewWriterSize|NewReadWriter)|tabwriter\.NewWriter|io\.Pipe|\w+\.(Accept|AcceptTCP|AcceptUnix|DialContext|Begin|BeginTx|StdinPipe|StdoutPipe|StderrPipe))\(|&?http\.Server\s*\{`

# The receiver's type is visible as one whose method returns an error: an HTTP
# body (resp.Body, r.Body), a declaration of the name with a known type in
# this file, or an assignment to it from a known constructor in the enclosing
# function. Text cannot see other types, so a project type with a Close that
# returns nothing (and one that returns an error) is left alone; upstream
# reports only the second.
_error_receiver(_, _, _, name) if name == "Body"

_error_receiver(content, _, _, name) if {
	regex.match(sprintf(`\b%s\s+(\[\]|\*)?%s`, [name, _error_closer_type]), content)
}

_error_receiver(_, lines, i, name) if {
	text := helpers.func_text(lines, i)
	regex.match(sprintf(`(^|[^\w.])(\w+\.)*%s(\s*,\s*[\w.]+)*\s*:?=\s*(%s)`, [name, _error_closer_ctor]), text)
}


# The statements a line holds: the line itself, and each statement of a
# function literal written on one line (`func() { f.Close() }`), which
# upstream reports the same as a statement on a line of its own.
_statements(c) := {c} | {s |
	some m in regex.find_all_string_submatch_n(`\bfunc\s*\([^()]*\)\s*\{([^{}]*)\}`, c, -1)
	some s in split(m[1], ";")
}

# The line carries on an expression from the line above (an argument list,
# an assignment or an operator), so it is not a statement of its own.
_continues(lines, i) if {
	i > 0
	regex.match(`(,|\(|=|\+|-|&&|\|\||\*|/)\s*$`, helpers.code(lines[i - 1]))
}

_dropped(_, _, _, c) if {
	some s in _statements(c)
	some pattern in _bare_calls
	regex.match(pattern, s)
}

_dropped(content, lines, i, c) if {
	some s in _statements(c)
	m := regex.find_all_string_submatch_n(_method_call, s, 1)[0]
	parts := split(m[1], ".")
	_error_receiver(content, lines, i, parts[count(parts) - 1])
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	content := input.file_contents[path]
	lines := split(content, "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	regex.match(`(os|io|Encoder|Close|Flush|Rollback|Shutdown|fmt|syscall|unix|mime)`, line)
	c := helpers.code(line)
	_dropped(content, lines, i, c)
	not _continues(lines, i)
	finding := {
		"rule_id": metadata.id,
		"message": "Error returned by this call is dropped; handle it, or discard it explicitly with `_ =` if it truly cannot matter",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
