# SPDX-License-Identifier: Apache-2.0
# Detect goroutines that start from context.Background() or context.TODO()
# while a request-scoped context is in scope.
#
# Upstream gosec reports a goroutine that builds its context from
# context.Background or context.TODO inside a function that already holds a
# context (a context.Context parameter or an *http.Request), because the
# goroutine then outlives cancellation of the caller. This rule reports such a
# call on a line inside a `go func` literal whose enclosing function has a
# context.Context or *http.Request parameter. Test files are skipped (tests
# have t.Context(), and upstream skips them without -tests).

package vulnetix.rules.gosec_g118

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G118",
	"name": "Context propagation failure",
	"description": "A goroutine started inside a function that receives a context.Context or an *http.Request creates its own context from context.Background() or context.TODO(), so it ignores the caller's cancellation and deadline. Derive the goroutine's context from the caller's (context.WithoutCancel when it must outlive the request on purpose). Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/context.go",
	"languages": ["go"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [400],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "context", "http"],
}

_indent(line) := count(line) - count(trim_left(line, " \t"))

# The line of the innermost `go func` literal, opened on an earlier line of
# the same function, whose body holds line i.
_goroutine(lines, i, start) := max(opened) if {
	opened := [j |
		some j in numbers.range(max([start, i - 40]), i - 1)
		regex.match(`^\s*go\s+func\s*\(`, lines[j])
		_indent(lines[i]) > _indent(lines[j])

		# No line between the two closes the literal at or left of its indent.
		not _closed_between(lines, j, i)
	]
	count(opened) > 0
}

_closed_between(lines, j, i) if {
	some k in numbers.range(j + 1, i - 1)
	startswith(trim_space(lines[k]), "}")
	_indent(lines[k]) <= _indent(lines[j])
}

# The enclosing function takes a context: a context.Context parameter or a
# request, on a func line between its start and line i.
_has_context(lines, start, i) if {
	some k in numbers.range(start, i)
	regex.match(`\bfunc\b.*(\w+\s+context\.Context|\*http\.Request)\b`, lines[k])
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, "context.")
	regex.match(`\bcontext\.(Background|TODO)\(\)`, helpers.code(line))
	start := helpers.func_start(lines, i)
	j := _goroutine(lines, i, start)
	_has_context(lines, start, i)
	finding := {
		"rule_id": metadata.id,
		"message": "Goroutine creates its context from context.Background()/TODO() while the caller's context is available; derive it from the caller's context so cancellation propagates",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": j + 1,
		"snippet": lines[j],
	}
}
