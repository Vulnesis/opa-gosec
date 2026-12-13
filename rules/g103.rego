# SPDX-License-Identifier: Apache-2.0
# Detect use of the unsafe package.
#
# Upstream gosec reports calls into package unsafe, not the import. This rule
# reports a line whose code (outside strings and comments) uses unsafe.Pointer
# or one of the unsafe functions, so the word "unsafe" in a label, a message
# or a JSON fixture no longer matches. Test files are skipped, as upstream
# does without -tests.

package vulnetix.rules.gosec_g103

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G103",
	"name": "Use of unsafe block",
	"description": "The unsafe package allows programs to bypass Go's type safety and memory safety guarantees. Use of unsafe can lead to memory corruption, undefined behaviour, and security vulnerabilities. Reported on each line that uses unsafe.Pointer or an unsafe function (Sizeof, Offsetof, Alignof, Add, Slice, SliceData, String, StringData) in code, as upstream gosec does; the import itself and the word inside strings or comments are not reported. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/unsafe.go",
	"languages": ["go"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [242],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "unsafe"],
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, "unsafe.")
	regex.match(`(^|[^\w.])unsafe\.(Pointer|Sizeof|Offsetof|Alignof|Add|Slice|SliceData|String|StringData)\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Use of package unsafe bypasses Go type and memory safety; audit it",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
