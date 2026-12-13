# SPDX-License-Identifier: Apache-2.0
# Detect implicit memory aliasing in range loops (pre-Go 1.22 semantics).
#
# Go 1.22 made range loop variables per-iteration, so the bug class only exists
# in modules whose go.mod declares a language version below 1.22. Upstream
# gosec stopped reporting G601 for Go 1.22 and later for the same reason. This
# rule reads the go directive of the nearest go.mod above each .go file and
# reports only when that go.mod is in the scan input and declares a version
# below 1.22 (or no go directive, which Go reads as 1.16). When no go.mod is
# visible (the scan root is below the module root, the input holds only
# changed files, or go.mod was excluded) the rule stays silent: upstream
# decides by the toolchain running it, and every supported toolchain is 1.22
# or later, so silence is what upstream reports for an unknown module too.

package vulnetix.rules.gosec_g601

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G601",
	"name": "Implicit memory aliasing in range loop",
	"description": "In Go versions before 1.22, the loop variable in a range loop is reused across iterations. Taking the address of the loop variable (&v) captures the same memory address, causing all iterations to see the last value. Use a local copy inside the loop body. Reported only for files in a module whose go.mod is in the scan and declares a version below 1.22 (or no go directive). From Go 1.22 every iteration has its own variable, and upstream gosec disables G601 when run by a Go 1.22+ toolchain, so a file with no visible go.mod is not reported.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/implicit_aliasing.go",
	"languages": ["go"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [118],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "range-loop", "aliasing"],
}

_range_re := `for\s+(\w+)\s*,\s*(\w+)\s*:=\s*range\b`

# The go.mod paths that could own path, one per ancestor directory.
_gomod_candidates(path) := [p |
	parts := split(path, "/")
	some n in numbers.range(0, count(parts) - 1)
	p := concat("/", array.concat(array.slice(parts, 0, n), ["go.mod"]))
]

# The nearest go.mod in the scan that owns path (the deepest ancestor).
_owning_gomod(path) := found[count(found) - 1] if {
	found := [p | some p in _gomod_candidates(path); input.file_contents[p]]
	count(found) > 0
}

# The module targets a Go version below 1.22: go 1.N with N < 22.
_legacy_go(gomod) if {
	m := regex.find_all_string_submatch_n(`(?m)^\s*go\s+(\d+)\.(\d+)`, input.file_contents[gomod], 1)[0]
	to_number(m[1]) == 1
	to_number(m[2]) < 22
}

# A go.mod with no go directive is read as Go 1.16.
_legacy_go(gomod) if not regex.match(`(?m)^\s*go\s+\d`, input.file_contents[gomod])

_shared_loopvars(path) if _legacy_go(_owning_gomod(path))

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	_shared_loopvars(path)
	content := input.file_contents[path]
	# File contains a range loop
	regex.match(_range_re, content)
	lines := split(content, "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	not startswith(trim_space(line), "//")
	# One of the nearby preceding lines (up to 5 back) is the range statement
	j := numbers.range(max([0, i - 5]), i)[_]
	m := regex.find_all_string_submatch_n(_range_re, lines[j], 1)[0]
	some name in [m[1], m[2]]
	name != "_"
	# The address of that loop variable is taken. A preceding & would make
	# it the && operator, and & followed by a letter only ever starts &name.
	regex.match(sprintf(`(^|[^&])&\s*%s\b`, [name]), line)
	finding := {
		"rule_id": metadata.id,
		"message": "Address of loop variable taken inside range loop — in Go < 1.22 all iterations share the same address; copy the variable first",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
