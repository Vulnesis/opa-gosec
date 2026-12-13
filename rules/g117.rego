# SPDX-License-Identifier: Apache-2.0
# Detect sensitive struct fields exposed through JSON marshaling.

#
# Upstream gosec reports a JSON, YAML, XML or TOML marshal call whose value
# has an exported field of a string or byte type whose name or serialized key
# matches its secret pattern as a whole word: api_key, access_token,
# client_secret, RefreshToken, password, secret, cred and the like. A bare
# Token, NextToken (pagination), MaxTokens or a progress token does not match,
# nor does a field of another type (`Secret bool`, `Token ProgressToken`).
# Text cannot follow a value to its marshal call, so this rule reports the
# field itself when it carries a json, yaml, xml or toml tag that does not
# omit it ("-"), using the same pattern and type test. Test files and
# generated files are skipped.

package vulnetix.rules.gosec_g117

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G117",
	"name": "Sensitive struct field exposed via JSON marshaling",
	"description": "An exported struct field of a string or byte type whose name or serialized key reads as a secret (api_key, access_token, client_secret, RefreshToken, password, secret) has a json, yaml, xml or toml tag that does not omit it, so marshaling the struct writes the secret out. Use a tag of \"-\" or a custom marshaler. Names that only contain a secret word (NextToken, MaxTokens, SecretAccessKey) and fields of other types are not reported, matching upstream gosec's pattern.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/secret_serialization.go",
	"languages": ["go"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [499],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "credentials", "json", "information-disclosure"],
}

# Upstream's default pattern, matched against the field name and each
# serialized key.
_secret_re := `(?i)\b((?:api|access|auth|bearer|client|oauth|private|refresh|session|jwt)[_-]?(?:key|secret|token)s?|password|passwd|pwd|pass|secret|cred|jwt)\b`

# An exported field of a string or byte type with a struct tag. Group 1 is the
# name, group 2 the tag.
_field_re := "^\\s*([A-Z]\\w*)\\s+(?:\\*?string|\\[\\]string|\\*?\\[\\]byte|\\[\\d+\\]byte|\\[\\]u?int8)\\s+`([^`]*)`"

_tag_re := `\b(json|yaml|xml|toml):"([^"]*)"`

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, ":\"")
	m := regex.find_all_string_submatch_n(_field_re, line, 1)[0]
	some t in regex.find_all_string_submatch_n(_tag_re, m[2], -1)
	key := split(t[2], ",")[0]
	key != "-"
	some candidate in [m[1], key]
	regex.match(_secret_re, candidate)
	finding := {
		"rule_id": metadata.id,
		"message": "Struct field with a secret name is serialized; tag it \"-\" or marshal it through a type that redacts it",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
