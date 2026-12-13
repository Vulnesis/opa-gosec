# SPDX-License-Identifier: Apache-2.0
# Detect SQL injection via taint: request input flowing into database query execution.
#
# The source (query, form, header, path or body input of an *http.Request)
# and the sink (Query, Exec, QueryRow and their Context forms) must sit in the
# same handler function. r.URL.Query() is a source, never a sink, and a call
# whose query is a constant string is not reported. Test files are skipped,
# as upstream does without -tests.

package vulnetix.rules.gosec_g701

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G701",
	"name": "SQL injection (taint analysis)",
	"description": "An HTTP handler reads user input from the request and runs a SQL query built from a non-constant string (db.Query, db.Exec, db.QueryRow and their Context forms) in the same function. Use parameterized queries or prepared statements to prevent SQL injection. A query given as a constant string literal is not reported. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/sql_taint.go",
	"languages": ["go"],
	"severity": "critical",
	"level": "error",
	"kind": "sast",
	"cwe": [89],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "sql-injection", "taint", "database"],
}

# A query call with arguments; URL.Query() has none and is excluded anyway.
_sink_re := `(^|[^\w])(\w+)\.(Query|Exec|QueryRow)(Context)?\(\s*[^)\s]`

# The query argument (after ctx in the Context forms) is a constant string,
# emptied to "" or `` by code().
_constant_query_re := "\\.(Query|Exec|QueryRow)(Context)?\\(\\s*([\\w.]+(\\(\\))?\\s*,\\s*)?(\"\"|``)\\s*(,|\\)|$)"

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	content := input.file_contents[path]
	contains(content, "*http.Request")
	lines := split(content, "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	regex.match(`\.(Query|Exec|QueryRow)`, line)
	code := helpers.code(line)
	m := regex.find_all_string_submatch_n(_sink_re, code, 1)[0]
	m[2] != "URL"
	not regex.match(_constant_query_re, code)
	text := helpers.handler_text(lines, i)
	regex.match(helpers.request_input_re, text)
	finding := {
		"rule_id": metadata.id,
		"message": "Potential SQL injection: request input and a non-constant SQL query meet in this handler; use parameterized queries",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
