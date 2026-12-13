# SPDX-License-Identifier: Apache-2.0
# Detect unsafe deserialization: request data flowing into decode/unmarshal functions.
#
# The source is the body or form/query input of an *http.Request (r, req or
# request) read in the same function as the decoder, not any io.ReadAll in
# the file: a client reading its own HTTP response, a file or stdin is not
# untrusted request input. The sink is a decoder or Unmarshal call of a
# serialization package; pem.Decode and other .Decode methods are not
# deserializers. JSON and XML decoding of a body capped with
# http.MaxBytesReader or io.LimitReader is not reported, since decoding into
# typed values is safe and the cap removes the size concern. Test files are
# skipped, as upstream does without -tests.

package vulnetix.rules.gosec_g709

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G709",
	"name": "Unsafe deserialization (taint analysis)",
	"description": "Data from an HTTP request is passed to a deserializer (gob, xml, yaml, json, msgpack, toml decoders or Unmarshal) in the same handler function. Deserializing untrusted data can lead to object injection, denial of service, or remote code execution depending on the format and libraries used. JSON or XML decoding of a request body capped with http.MaxBytesReader or io.LimitReader is not reported. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/deserialization.go",
	"languages": ["go"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [502],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "deserialization", "taint"],
}

_sink_re := `\b(gob|xml|json|yaml|msgpack|toml|cbor)\.(NewDecoder|Unmarshal)\(`

# Decoding into typed values with a size cap: only the size could hurt.
_capped(format, text) if {
	format in {"json", "xml"}
	regex.match(`MaxBytesReader\(|LimitReader\(`, text)
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	content := input.file_contents[path]
	contains(content, "*http.Request")
	lines := split(content, "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, ".")
	m := regex.find_all_string_submatch_n(_sink_re, helpers.code(line), 1)[0]
	text := helpers.handler_text(lines, i)
	regex.match(helpers.request_input_re, text)
	not _capped(m[1], text)
	finding := {
		"rule_id": metadata.id,
		"message": "Request data is deserialized in this handler; validate input, cap its size (http.MaxBytesReader) and prefer typed, safe decoders",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
