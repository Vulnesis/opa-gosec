# SPDX-License-Identifier: Apache-2.0
# Detect SQL queries built by string concatenation.
#
# Upstream gosec reports a + whose string-literal operand reads as SQL and
# whose other operand is not a constant. This rule requires a string literal
# on the line that holds SQL as whole keywords, and a + that joins a literal
# to a non-literal operand in the code (outside strings and comments). A
# keyword inside a longer word ("created", "alternative") never matches.

package vulnetix.rules.gosec_g202

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G202",
	"name": "SQL query built with string concatenation",
	"description": "A SQL statement string is assembled using the + operator: a string literal holding SQL keywords is concatenated with a variable or call. Concatenating user-controlled values into SQL queries creates SQL injection vulnerabilities. Use parameterized queries instead. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/sql.go",
	"languages": ["go"],
	"severity": "critical",
	"level": "error",
	"kind": "sast",
	"cwe": [89],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "sql-injection", "database"],
}

# A literal ("" once emptied) joined by + to an identifier, call or index.
_concat_re := "(\"\"|``)\\s*\\+\\s*[A-Za-z_(]|[\\w)\\]]\\s*\\+\\s*(\"\"|``)"

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, "+")
	regex.match(_concat_re, helpers.code(line))
	some lit in helpers.literals(line)
	helpers.sql_text(lit)
	finding := {
		"rule_id": metadata.id,
		"message": "SQL query constructed by string concatenation — use parameterized queries to prevent SQL injection",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
