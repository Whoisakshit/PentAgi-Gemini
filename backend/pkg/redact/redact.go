package redact

import (
	"regexp"
	"strings"
)

const placeholder = "[REDACTED]"

var (
	// HTTP header lines containing authentication or session secrets.
	headerSecretRe = regexp.MustCompile(`(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-session-token)\s*:\s*([^\r\n]+)`)

	// Inline header syntax inside shell commands (e.g. -H 'Cookie: ...', 'Authorization: Bearer ...').
	inlineHeaderRe = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-session-token)\s*:\s*([^\r\n"';|&]+)`)

	// Common key=value or JSON credential fields.
	kvSecretRe = regexp.MustCompile(`(?i)\b(bearer\s+|api[_-]?key["']?\s*[=:]\s*["']?|token["']?\s*[=:]\s*["']?|access[_-]?token["']?\s*[=:]\s*["']?|refresh[_-]?token["']?\s*[=:]\s*["']?|client[_-]?secret["']?\s*[=:]\s*["']?|password["']?\s*[=:]\s*["']?|passwd["']?\s*[=:]\s*["']?|secret["']?\s*[=:]\s*["']?|session[_-]?id["']?\s*[=:]\s*["']?|connect\.sid["']?\s*[=:]\s*["']?|phpsessid["']?\s*[=:]\s*["']?|jsessionid["']?\s*[=:]\s*["']?)([^\s"'&,;}\]]+)`)

	// URL userinfo credentials: scheme://user:pass@host
	urlUserInfoRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+:[^/\s@]+@)`)

	// Well-known secret token formats.
	jwtRe        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	googleKeyRe  = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	openAIKeyRe  = regexp.MustCompile(`\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b`)
	anthropicRe  = regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)
	githubTokRe  = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)
	githubPatRe  = regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`)
	awsAccessRe  = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	slackTokRe   = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// Text redacts authentication headers, cookies, session tokens, API keys, JWTs,
// URL credentials, and PEM private keys from arbitrary log, command, or HTTP text.
func Text(input string) string {
	if input == "" {
		return ""
	}
	out := privateKeyRe.ReplaceAllString(input, "-----BEGIN PRIVATE KEY-----\n"+placeholder+"\n-----END PRIVATE KEY-----")
	out = urlUserInfoRe.ReplaceAllString(out, "${1}"+placeholder+"@")
	out = headerSecretRe.ReplaceAllStringFunc(out, func(match string) string {
		idx := strings.IndexByte(match, ':')
		if idx < 0 {
			return placeholder
		}
		name := match[:idx]
		val := strings.TrimSpace(match[idx+1:])
		if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Proxy-Authorization") {
			parts := strings.Fields(val)
			if len(parts) >= 2 && (strings.EqualFold(parts[0], "Bearer") || strings.EqualFold(parts[0], "Basic") || strings.EqualFold(parts[0], "Digest") || strings.EqualFold(parts[0], "Token")) {
				return name + ": " + parts[0] + " " + placeholder
			}
		}
		return name + ": " + placeholder
	})
	out = inlineHeaderRe.ReplaceAllStringFunc(out, func(match string) string {
		if strings.Contains(match, placeholder) {
			return match
		}
		idx := strings.IndexByte(match, ':')
		if idx < 0 {
			return placeholder
		}
		name := match[:idx]
		val := strings.TrimSpace(match[idx+1:])
		if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Proxy-Authorization") {
			parts := strings.Fields(val)
			if len(parts) >= 2 && (strings.EqualFold(parts[0], "Bearer") || strings.EqualFold(parts[0], "Basic") || strings.EqualFold(parts[0], "Digest") || strings.EqualFold(parts[0], "Token")) {
				return name + ": " + parts[0] + " " + placeholder
			}
		}
		return name + ": " + placeholder
	})
	out = kvSecretRe.ReplaceAllStringFunc(out, func(match string) string {
		// Preserve already-redacted values.
		if strings.Contains(match, placeholder) {
			return match
		}
		sub := kvSecretRe.FindStringSubmatch(match)
		if len(sub) != 3 {
			return match
		}
		return sub[1] + placeholder
	})
	out = jwtRe.ReplaceAllString(out, "[REDACTED_JWT]")
	out = anthropicRe.ReplaceAllString(out, "[REDACTED_API_KEY]")
	out = openAIKeyRe.ReplaceAllString(out, "[REDACTED_API_KEY]")
	out = googleKeyRe.ReplaceAllString(out, "[REDACTED_API_KEY]")
	out = githubPatRe.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = githubTokRe.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = awsAccessRe.ReplaceAllString(out, "[REDACTED_AWS_KEY]")
	out = slackTokRe.ReplaceAllString(out, "[REDACTED_TOKEN]")
	return out
}

// WrapUntrusted encloses target-controlled output in clear boundary markers and
// neutralizes attempts to close those markers early, mitigating prompt injection.
func WrapUntrusted(source, content string) string {
	sanitized := strings.ReplaceAll(content, "</untrusted_target_data>", "&lt;/untrusted_target_data&gt;")
	sanitized = strings.ReplaceAll(sanitized, "<untrusted_target_data", "&lt;untrusted_target_data")
	return "<untrusted_target_data source=\"" + strings.ReplaceAll(source, `"`, "") + "\">\n" +
		sanitized + "\n</untrusted_target_data>"
}
