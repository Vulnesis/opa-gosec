# SPDX-License-Identifier: Apache-2.0
# Detect binding to all network interfaces.
#
# Upstream gosec reports net.Listen and tls.Listen when the address resolves
# to 0.0.0.0 or an empty host (":8080"). This rule reports a listen call
# (net.Listen, net.ListenPacket, tls.Listen, http.ListenAndServe and
# ListenAndServeTLS) whose address literal is "0.0.0.0:port", "0.0.0.0" or
# ":port", and a server or listener address literal ("0.0.0.0:port" or
# ":port" given to an Addr field or a listen/bind/host variable). The address
# must be the whole literal, so 0.0.0.0/0 in a CIDR list, 120.0.0.0, or a
# hosts-file line in a string no longer match. Test files are skipped, as
# upstream does without -tests.

package vulnetix.rules.gosec_g102

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G102",
	"name": "Bind to all interfaces",
	"description": "The application binds to all network interfaces: a listen call or server address uses 0.0.0.0 or an empty host (\":8080\"). This exposes the service on all available interfaces, including external ones, which may not be intended. Only a whole address literal counts, so CIDR ranges such as 0.0.0.0/0 and addresses that merely contain 0.0.0.0 are not reported. Test files are skipped, as upstream gosec does by default.",
	"help_uri": "https://github.com/securego/gosec/blob/master/rules/bind.go",
	"languages": ["go"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [200],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["go", "gosec", "network"],
}

# An address literal for every interface: "0.0.0.0", "0.0.0.0:port" or ":port".
_any_addr := `"(0\.0\.0\.0(:\d*)?|:\d+)"`

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, "Listen")
	not helpers.comment_line(line)
	regex.match(`\b(net\.Listen|net\.ListenPacket|tls\.Listen|ListenAndServe|ListenAndServeTLS)\s*\(`, helpers.code(line))
	regex.match(sprintf(`\b(net\.Listen|net\.ListenPacket|tls\.Listen)\s*\(\s*"[^"]*"\s*,\s*%s|ListenAndServe(TLS)?\s*\(\s*%s`, [_any_addr, _any_addr]), line)
	finding := {
		"rule_id": metadata.id,
		"message": "Listening on all interfaces (0.0.0.0 or an empty host); bind to a specific address unless exposure is intended",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

findings contains finding if {
	some path in object.keys(input.file_contents)
	endswith(path, ".go")
	not helpers.test_file(path)
	lines := split(input.file_contents[path], "\n")
	not helpers.generated_lines(lines)
	some i, line in lines
	contains(line, `:`)
	not helpers.comment_line(line)
	regex.match(sprintf(`(?i)(\bAddr\s*:|(listen|bind|host)\w*\s*:?=)\s*%s`, [`"(0\.0\.0\.0:\d*|:\d+)"`]), line)
	finding := {
		"rule_id": metadata.id,
		"message": "Server address binds to all interfaces (0.0.0.0 or an empty host); bind to a specific address unless exposure is intended",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
