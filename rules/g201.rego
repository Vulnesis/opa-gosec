# SPDX-License-Identifier: Apache-2.0
# Detect SQL queries built with fmt.Sprintf.
#
# Upstream gosec reports fmt.Sprintf when its format string reads as SQL and
# the call has arguments. This rule takes the format literal itself (on the
# Sprintf line or the lines after it), requires SQL in it as whole keywords
# (so "created", "executed" or "dropped" in a message are not CREATE, EXEC
# or DROP), and requires a %s, %v or %q verb that can splice text into the
# query. A keyword in a comment or another argument does not count.

package vulnetix.rules.gosec_g201

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G201",
	"name": "SQL query formatted with Sprintf",
	"description": "A SQL query string is constructed using fmt.Sprintf with a %s, %v or %q verb. If any of the format arguments originate from user input, this is a SQL injection vulnerability. Use parameterized queries or prepared statements instead. Only the format literal is checked, for SQL keywords as whole words. Test files are skipped, as upstream gosec does by default.",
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

# The format literal passed to fmt.Sprintf on line i, which may open on the
# next line or run over several (a raw string). A comment after an open
# parenthesis at the end of the Sprintf line is dropped first.
_format(lines, i) := concat("", [m[1], m[2]]) if {
	first := regex.replace(lines[i], "\\(\\s*//[^\"`]*$", "(")
	window := concat("\n", array.concat([first], array.slice(lines, i + 1, i + 12)))
	m := regex.find_all_string_submatch_n("fmt\\.Sprintf\\(\\s*(?:\"((?:[^\"\\\\]|\\\\.)*)\"|`([^`]*)`)", window, 1)[0]
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, "fmt.Sprintf(")
	contains(helpers.code(line), "fmt.Sprintf(")
	format := _format(lines, i)
	regex.match(`%[-+# 0-9.*]*[svq]`, format)
	helpers.sql_text(format)
	finding := {
		"rule_id": metadata.id,
		"message": "SQL query built with fmt.Sprintf — use parameterized queries to prevent SQL injection",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
