# SPDX-License-Identifier: Apache-2.0
# Detect calls whose error result is dropped by calling them as a statement.
#
# Upstream gosec reports a call used as a bare statement when the callee
# returns an error. It does not report an explicit blank assignment
# (`_ = f()`, `v, _ := f()`) unless run in audit mode, and comma-ok forms
# (`v, ok := m[k]`, `v, ok := x.(T)`) are not calls at all. Text cannot see
# return types, so this rule reports bare statements that call functions
# known to return an error: the os file and environment functions, io copy
# and write helpers, encoder Encode chains, and the Close, Shutdown and
# Rollback methods. An explicit `_ =` is treated as an intentional discard.
# Calls upstream allows by default never match (fmt.Print*/Fprint*,
# bytes.Buffer and strings.Builder writes, hash.Hash.Write, os.Unsetenv), nor
# does a deferred call, which upstream does not report either. Test files are
# skipped, as upstream does without -tests.

package vulnetix.rules.gosec_g104

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G104",
	"name": "Errors unhandled",
	"description": "A function that returns an error is called as a bare statement, so the error is silently dropped. Unhandled errors can hide failures and lead to unexpected program states or security issues. Reported for calls known to return an error (os file and environment functions, io.Copy and friends, Encode on a new encoder, and Close, Shutdown and Rollback methods). An explicit blank assignment such as `_ = f.Close()` is treated as an intentional discard and not reported, matching upstream gosec outside audit mode; comma-ok forms and deferred calls are never reported. Test files are skipped, as upstream gosec does by default.",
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
	`^\s*[A-Za-z_][\w.]*\.(Close|Rollback)\(\)\s*;?\s*$`,
	`^\s*[A-Za-z_][\w.]*\.Shutdown\([^()]*\)\s*;?\s*$`,
]

# The line carries on an expression from the line above (an argument list,
# an assignment or an operator), so it is not a statement of its own.
_continues(lines, i) if {
	i > 0
	regex.match(`(,|\(|=|\+|-|&&|\|\||\*|/)\s*$`, helpers.code(lines[i - 1]))
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	some i, line in lines
	regex.match(`(os|io|Encoder|Close|Rollback|Shutdown)`, line)
	some pattern in _bare_calls
	regex.match(pattern, helpers.code(line))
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
