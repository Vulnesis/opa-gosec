# SPDX-License-Identifier: Apache-2.0
# Detect secret-bearing struct fields that a serializer will write out.
#
# A struct field that holds a secret and carries a json, yaml, xml or toml
# tag is written out whenever the struct is marshaled: into a log line, an
# API response or a file. This rule reports such a field when its name or its
# tag key denotes a secret. Names are split into words (camelCase, snake_case
# and kebab-case all split the same way) and judged as words, not substrings:
#   - a secret word on its own: password, passwd, passphrase, secret,
#     credential, creds;
#   - a key that is secret by kind: api key, private key, signing key,
#     encryption key, master key;
#   - a token in an authentication context: access, refresh, auth, bearer,
#     session, id, oauth, api or jwt token, and a bare jwt.
# A name whose last word only describes the secret (PasswordHint,
# SecretName, TokenURL, ApiKeyID) is not the secret itself and is skipped, as
# is a bare token (NextToken pagination, an LSP progress token, a model's
# output token), a list of names (Secrets []string) and any field that is
# not a string or bytes (`Secret bool`, `MaxTokens int`). A tag of "-" omits
# the field. Test files and generated files are skipped.

package vulnetix.rules.gosec_g117

import data.vulnetix.gosec_helpers as helpers
import rego.v1

metadata := {
	"id": "GOSEC-G117",
	"name": "Sensitive struct field exposed via JSON marshaling",
	"description": "An exported string or byte field whose name or json, yaml, xml or toml tag key denotes a secret (a password, passphrase, secret, credential, API or private key, or an access, refresh, session or ID token) carries a tag that does not omit it, so marshaling the struct writes the secret out. Use a tag of \"-\" or a type that redacts the value. Names are judged as whole words: pagination and model tokens, names that only describe a secret (PasswordHint, TokenURL) and fields of other types are not reported.",
	"help_uri": "https://github.com/securego/gosec#available-rules",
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

# An exported field of a string or byte type with a struct tag. A []string
# is left out: a list field named Secrets or Passwords usually holds names or
# paths of secrets (a schema's list of sensitive attributes), not values. Group 1 is the
# name, group 2 the tag.
_field_re := "^\\s*([A-Z]\\w*)\\s+(?:\\*?string|\\*?\\[\\]byte|\\[\\d+\\]byte|\\[\\]u?int8)\\s+`([^`]*)`"

_tag_re := `\b(json|yaml|xml|toml):"([^"]*)"`

# words(name) is name split at case changes and separators, lower-cased:
# "ClientSecret", "client_secret" and "client-secret" all give
# ["client", "secret"].
_words(name) := [w |
	spaced := regex.replace(regex.replace(name, `([a-z0-9])([A-Z])`, "${1} ${2}"), `([A-Z]+)([A-Z][a-z])`, "${1} ${2}")
	some w in regex.split(`[\s_.\-]+`, lower(spaced))
	w != ""
]

_secret_word := {"password", "passwd", "passphrase", "secret", "credential", "credentials", "creds"}

_secret_key_kind := {"api", "private", "signing", "encryption", "master"}

_auth_token_kind := {"access", "refresh", "auth", "bearer", "session", "id", "oauth", "api", "jwt"}

# Last words that describe a secret rather than hold one.
_qualifier := {
	"hint", "policy", "length", "len", "count", "min", "max", "file", "path", "dir",
	"env", "url", "uri", "endpoint", "name", "id", "ids", "type", "kind", "field",
	"prompt", "required", "set", "enabled", "expiry", "expires", "expiration", "ttl",
	"header", "ref", "arn", "version", "rotation", "hash", "prefix", "suffix", "label",
}

_is_secret(words) if {
	some w in words
	_secret_word[w]
}

_is_secret(words) if {
	some i, w in words
	i > 0
	w in {"key", "keys"}
	_secret_key_kind[words[i - 1]]
}

_is_secret(words) if {
	some w in words
	w in {"apikey", "privatekey", "accesstoken", "refreshtoken", "idtoken", "authtoken", "jwt"}
}

_is_secret(words) if {
	some i, w in words
	i > 0
	w in {"token", "tokens"}
	_auth_token_kind[words[i - 1]]
}

# "OAuth" splits as "o auth"; join it back so "oauth token" is judged too.
_secret_name(name) if {
	words := _words(name)
	not _qualifier[words[count(words) - 1]]
	_is_secret(words)
}

_secret_name(name) if {
	words := _words(regex.replace(name, `OAuth`, "Oauth"))
	not _qualifier[words[count(words) - 1]]
	_is_secret(words)
}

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
	_secret_name(candidate)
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
