# SPDX-License-Identifier: Apache-2.0
# Detect XSS via taint: request input written to an HTTP response without escaping.
#
# The source (query, form, header or path input of an *http.Request) and the
# sink (fmt.Fprint*(w, ...), w.Write, io.WriteString(w, ...)) must sit in the
# same handler function, not anywhere in the file. A write of a constant
# string only, a handler that sets a non-HTML Content-Type (JSON, plain text)
# and one that escapes with html.EscapeString or template.HTMLEscapeString
# are not reported, nor is any file that uses html/template. Test files are
# skipped, as upstream does without -tests.

package vulnetix.rules.gosec_g705

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G705",
	"name": "XSS — cross-site scripting (taint analysis)",
	"description": "An HTTP handler reads user input from the request and writes to the response writer (fmt.Fprintf(w,...), w.Write, io.WriteString(w,...)) in the same function without HTML escaping. This can enable Cross-Site Scripting attacks. Handlers that set a non-HTML Content-Type, escape output, or write only constant strings are not reported. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/xss_taint.go",
	"languages": ["go"],
	"severity": "critical",
	"level": "error",
	"kind": "sast",
	"cwe": [79],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "xss", "taint", "http"],
}

# Request input other than the body, which is not echoed as markup.
_source_re := `\b(r|req|request)\.(URL\.Query\(\)|URL\.RawQuery|URL\.Path|FormValue\(|PostFormValue\(|Form\b|PostForm\b|Header\.Get\(|PathValue\()`

_sink_re := `\bfmt\.Fprint(f|ln)?\(\s*w\s*,|\bw\.Write\(|\bio\.WriteString\(\s*w\s*,`

# A write whose only argument is a constant string (emptied to "").
_constant_write_re := `^\s*(fmt\.Fprint(f|ln)?\(\s*w\s*,\s*""\s*\)|w\.Write\(\s*\[\]byte\(\s*""\s*\)\s*\)|io\.WriteString\(\s*w\s*,\s*""\s*\))\s*$`

# The handler's response is not HTML, or its output is escaped.
_safe_handler(text) if regex.match(`(?i)Content-Type"\s*,\s*"(application/(json|problem\+json|octet-stream|x-ndjson)|text/(plain|csv|event-stream))`, text)

_safe_handler(text) if regex.match(`\b(html\.EscapeString|template\.HTMLEscapeString|template\.HTMLEscaper)\(`, text)

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	content := input.file_contents[path]
	contains(content, "*http.Request")
	not contains(content, `"html/template"`)
	lines := split(content, "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, "w")
	code := helpers.code(line)
	regex.match(_sink_re, code)
	not regex.match(_constant_write_re, trim_space(code))
	text := helpers.handler_text(lines, i)
	regex.match(_source_re, text)
	not _safe_handler(text)
	finding := {
		"rule_id": metadata.id,
		"message": "Potential XSS: request input reaches this response write in the same handler without HTML escaping; use html/template or html.EscapeString",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
