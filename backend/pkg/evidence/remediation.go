package evidence

import "strings"

type remediationProfile struct {
	CWE         string
	CVSSScore   float64
	CVSSVector  string
	Remediation string
}

var categoryProfiles = map[string]remediationProfile{
	"sqli": {
		CWE:         "CWE-89",
		CVSSScore:   9.8,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Remediation: "Use parameterized queries/prepared statements everywhere, enforce strict allowlists for dynamic identifiers (ORDER BY/table names), apply least-privilege DB roles, and suppress raw database error messages.",
	},
	"xss": {
		CWE:         "CWE-79",
		CVSSScore:   6.1,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		Remediation: "Apply context-aware output encoding, sanitize rich HTML with an allowlist sanitizer (e.g., DOMPurify), avoid dangerous DOM sinks (innerHTML/eval), and deploy a strict nonce-based Content-Security-Policy.",
	},
	"ssrf": {
		CWE:         "CWE-918",
		CVSSScore:   8.6,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
		Remediation: "Enforce strict destination host/scheme allowlists, resolve DNS once and block loopback/private/link-local/metadata IPs (IPv4 & IPv6), disable or revalidate HTTP redirects, and require IMDSv2 on cloud workloads.",
	},
	"csrf": {
		CWE:         "CWE-352",
		CVSSScore:   6.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
		Remediation: "Require cryptographically random per-session/per-request CSRF tokens on all state-changing endpoints, set SameSite=Lax/Strict on session cookies, and validate Origin/Referer headers server-side.",
	},
	"idor": {
		CWE:         "CWE-639",
		CVSSScore:   8.1,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		Remediation: "Enforce object-level authorization and tenant ownership checks server-side on every endpoint using the authenticated principal; never trust client-supplied user/tenant IDs or rely on opaque IDs alone.",
	},
	"auth": {
		CWE:         "CWE-287",
		CVSSScore:   8.8,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Remediation: "Rotate session identifiers upon login/privilege change, invalidate server-side sessions on logout/password reset, enforce strong MFA & rate limits, and apply uniform deny-by-default authorization middleware.",
	},
	"jwt": {
		CWE:         "CWE-347",
		CVSSScore:   8.1,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		Remediation: "Pin allowed signing algorithms server-side (reject 'none' and alg confusion), use high-entropy secrets or asymmetric keys, validate exp/nbf/iss/aud claims strictly, and never trust unsanitized kid/jku headers.",
	},
	"oauth": {
		CWE:         "CWE-346",
		CVSSScore:   7.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
		Remediation: "Require exact-match redirect_uri allowlists, enforce PKCE (S256) and cryptographic state parameters, disable implicit flow, and bind authorization codes to the initiating client and user session.",
	},
	"ssti": {
		CWE:         "CWE-1336",
		CVSSScore:   9.8,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Remediation: "Never pass untrusted user input as template source; supply data only as template context variables and use logic-less or strictly sandboxed templates.",
	},
	"xxe": {
		CWE:         "CWE-611",
		CVSSScore:   7.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Remediation: "Disable DTDs, external entities, and XInclude in all XML parsers (defusedxml/secure parser flags) and validate inputs against strict schemas.",
	},
	"traversal": {
		CWE:         "CWE-22",
		CVSSScore:   7.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Remediation: "Canonicalize resolved file paths, verify the final path stays strictly within an allowed base directory, map file access through opaque IDs, and reject null bytes/encoded separators.",
	},
	"redirect": {
		CWE:         "CWE-601",
		CVSSScore:   6.1,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		Remediation: "Restrict redirects to relative paths or an explicit exact-origin allowlist and validate scheme/host after full URL normalization.",
	},
	"cors": {
		CWE:         "CWE-942",
		CVSSScore:   7.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
		Remediation: "Never reflect arbitrary Origin headers with Access-Control-Allow-Credentials: true; compare against an exact allowlist of trusted origins, reject null origin, and include Vary: Origin.",
	},
	"graphql": {
		CWE:         "CWE-200",
		CVSSScore:   5.3,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Remediation: "Enforce per-resolver authorization checks, disable introspection in production, cap query depth/complexity/aliases/batch size, and enforce timeouts and rate limits.",
	},
	"race": {
		CWE:         "CWE-362",
		CVSSScore:   7.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:H",
		Remediation: "Use atomic database updates, serializable transactions or row-level locks (SELECT ... FOR UPDATE), enforce unique constraints, and require idempotency keys on state-changing operations.",
	},
	"logic": {
		CWE:         "CWE-840",
		CVSSScore:   7.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		Remediation: "Enforce business invariants, pricing, role transitions, and approval state machines exclusively on the server using transactional consistency and audit logging.",
	},
	"mass_assign": {
		CWE:         "CWE-915",
		CVSSScore:   8.1,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		Remediation: "Bind request payloads to explicit allowlisted DTOs/schemas per endpoint and role; block client writes to role, is_admin, tenant_id, price, balance, and ownership fields.",
	},
	"prototype_pollution": {
		CWE:         "CWE-1321",
		CVSSScore:   7.3,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
		Remediation: "Filter __proto__, constructor, and prototype keys during recursive merges, use Object.create(null) for dictionaries, validate JSON against strict schemas, and freeze Object.prototype where feasible.",
	},
	"smuggling": {
		CWE:         "CWE-444",
		CVSSScore:   8.1,
		CVSSVector:  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
		Remediation: "Use HTTP/2 end-to-end where possible, normalize ambiguous Content-Length/Transfer-Encoding headers at edge proxies, and align HTTP parsing strictly across proxy and origin servers.",
	},
	"cache": {
		CWE:         "CWE-525",
		CVSSScore:   6.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
		Remediation: "Ignore unkeyed forwarding headers when constructing responses, configure strict Cache-Control: private, no-store on authenticated/dynamic routes, and never cache by static file extension alone.",
	},
	"websocket": {
		CWE:         "CWE-1385",
		CVSSScore:   7.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
		Remediation: "Authenticate WebSocket upgrades server-side, validate the Origin header strictly to prevent CSWSH, authorize every individual message/channel subscription, and enforce message rate/size limits.",
	},
	"secret": {
		CWE:         "CWE-798",
		CVSSScore:   8.2,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		Remediation: "Immediately revoke and rotate exposed credentials, move secrets to a dedicated secret manager/vault, strip secrets from client bundles and git history, and add pre-commit secret scanning.",
	},
	"tls": {
		CWE:         "CWE-326",
		CVSSScore:   5.3,
		CVSSVector:  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Remediation: "Disable TLS 1.0/1.1 and weak/anonymous ciphers, enforce TLS 1.2+ with AEAD suites, renew expired/invalid certificates automatically, and enable HSTS.",
	},
	"sast": {
		CWE:         "CWE-710",
		CVSSScore:   5.3,
		CVSSVector:  "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		Remediation: "Remediate the flagged insecure code pattern, add regression unit tests, and run SAST/SCA gates automatically in CI.",
	},
	"sca": {
		CWE:         "CWE-1104",
		CVSSScore:   7.0,
		CVSSVector:  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L",
		Remediation: "Upgrade affected dependencies to patched versions, regenerate lockfiles, verify exploitability in context, and maintain an SBOM for continuous monitoring.",
	},
	"iac": {
		CWE:         "CWE-16",
		CVSSScore:   6.5,
		CVSSVector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Remediation: "Apply least-privilege IAM/RBAC policies, remove public storage exposure, drop unnecessary container capabilities, and enforce IaC checks in CI/CD.",
	},
	"mobile": {
		CWE:         "CWE-926",
		CVSSScore:   6.8,
		CVSSVector:  "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		Remediation: "Restrict exported Android components, disable cleartext traffic and debuggable flags, store secrets in OS Keystore/Keychain rather than code/prefs, and enforce strict deep-link and TLS validation.",
	},
}

// inferCategory derives a normalized finding category from explicit category or title text.
func inferCategory(explicit, title string) string {
	cat := strings.TrimSpace(strings.ToLower(explicit))
	if _, ok := categoryProfiles[cat]; ok {
		return cat
	}
	lower := strings.ToLower(title)
	switch {
	case strings.Contains(lower, "sql"):
		return "sqli"
	case strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site script"):
		return "xss"
	case strings.Contains(lower, "ssrf"):
		return "ssrf"
	case strings.Contains(lower, "csrf"):
		return "csrf"
	case strings.Contains(lower, "idor") || strings.Contains(lower, "bola") || strings.Contains(lower, "broken access"):
		return "idor"
	case strings.Contains(lower, "jwt"):
		return "jwt"
	case strings.Contains(lower, "oauth") || strings.Contains(lower, "oidc"):
		return "oauth"
	case strings.Contains(lower, "ssti") || strings.Contains(lower, "template injection"):
		return "ssti"
	case strings.Contains(lower, "xxe"):
		return "xxe"
	case strings.Contains(lower, "traversal") || strings.Contains(lower, "lfi"):
		return "traversal"
	case strings.Contains(lower, "redirect"):
		return "redirect"
	case strings.Contains(lower, "cors"):
		return "cors"
	case strings.Contains(lower, "graphql"):
		return "graphql"
	case strings.Contains(lower, "race") || strings.Contains(lower, "toctou"):
		return "race"
	case strings.Contains(lower, "mass assign"):
		return "mass_assign"
	case strings.Contains(lower, "prototype"):
		return "prototype_pollution"
	case strings.Contains(lower, "smuggl"):
		return "smuggling"
	case strings.Contains(lower, "cache"):
		return "cache"
	case strings.Contains(lower, "websocket") || strings.Contains(lower, "cswsh"):
		return "websocket"
	case strings.Contains(lower, "secret") || strings.Contains(lower, "credential") || strings.Contains(lower, "trufflehog") || strings.Contains(lower, "gitleaks"):
		return "secret"
	case strings.Contains(lower, "tls") || strings.Contains(lower, "ssl"):
		return "tls"
	case strings.Contains(lower, "sca") || strings.Contains(lower, "dependency") || strings.Contains(lower, "osv"):
		return "sca"
	case strings.Contains(lower, "iac") || strings.Contains(lower, "checkov") || strings.Contains(lower, "kubernetes"):
		return "iac"
	case strings.Contains(lower, "sast") || strings.Contains(lower, "semgrep"):
		return "sast"
	case strings.Contains(lower, "android") || strings.Contains(lower, "ios") || strings.Contains(lower, "apk") || strings.Contains(lower, "ipa"):
		return "mobile"
	case strings.Contains(lower, "session") || strings.Contains(lower, "mfa") || strings.Contains(lower, "otp") || strings.Contains(lower, "auth") || strings.Contains(lower, "privilege"):
		return "auth"
	case strings.Contains(lower, "logic") || strings.Contains(lower, "price") || strings.Contains(lower, "coupon") || strings.Contains(lower, "workflow"):
		return "logic"
	default:
		return cat
	}
}

// enrichFindingMetadata fills missing CWE, baseline CVSS vector/score, and
// category-specific remediation without overwriting caller-provided values.
func enrichFindingMetadata(f *Finding) {
	if f == nil {
		return
	}
	f.Category = inferCategory(f.Category, f.Title)
	prof, ok := categoryProfiles[f.Category]
	if !ok {
		return
	}
	if f.CWE == "" {
		f.CWE = prof.CWE
	}
	if f.CVSSScore <= 0 {
		f.CVSSScore = defaultCVSSForSeverity(f.Severity, prof.CVSSScore)
	}
	if f.CVSSVector == "" {
		f.CVSSVector = prof.CVSSVector
	}
	if strings.TrimSpace(f.Remediation) == "" {
		f.Remediation = prof.Remediation
	}
}

func defaultCVSSForSeverity(sev Severity, fallback float64) float64 {
	switch sev {
	case SeverityCritical:
		if fallback >= 9.0 {
			return fallback
		}
		return 9.1
	case SeverityHigh:
		if fallback >= 7.0 && fallback < 9.0 {
			return fallback
		}
		return 7.5
	case SeverityMedium:
		if fallback >= 4.0 && fallback < 7.0 {
			return fallback
		}
		return 5.5
	case SeverityLow:
		if fallback > 0 && fallback < 4.0 {
			return fallback
		}
		return 3.1
	case SeverityInfo:
		return 0.0
	default:
		return fallback
	}
}
