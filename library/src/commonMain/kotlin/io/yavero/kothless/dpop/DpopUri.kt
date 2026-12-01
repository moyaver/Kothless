package io.yavero.kothless.dpop

import io.yavero.kothless.KothlessException

/**
 * URI normalization helpers following RFC 9449 Section 4.2 (`htu` claim: scheme + authority + path,
 * without query or fragment).
 */
public object DpopUri {
    /**
     * Normalizes [rawUri] into an RFC 9449 `htu` URI by stripping any `?query` and `#fragment`,
     * validating `http` or `https` scheme with a non-empty host, lowercasing scheme and host,
     * and preserving path case.
     */
    public fun normalizeHtu(rawUri: String): String {
        if (rawUri.isBlank() || rawUri.any { it.code < 0x20 || it.isWhitespace() }) {
            throw KothlessException.EncodingException("Invalid HTTP target URI '$rawUri'.")
        }
        val cutQuery = rawUri.indexOf('?')
        val cutFrag = rawUri.indexOf('#')
        val cutAt = when {
            cutQuery >= 0 && cutFrag >= 0 -> minOf(cutQuery, cutFrag)
            cutQuery >= 0 -> cutQuery
            cutFrag >= 0 -> cutFrag
            else -> rawUri.length
        }
        val stripped = rawUri.substring(0, cutAt)
        val schemeSep = stripped.indexOf("://")
        if (schemeSep <= 0) {
            throw KothlessException.EncodingException("HTTP target URI must contain scheme://authority: '$rawUri'.")
        }
        val scheme = stripped.substring(0, schemeSep).lowercase()
        if (scheme != "http" && scheme != "https") {
            throw KothlessException.EncodingException("DPoP htu scheme must be http or https, got '$scheme'.")
        }
        val rest = stripped.substring(schemeSep + 3)
        val slashIdx = rest.indexOf('/')
        val authority = if (slashIdx >= 0) rest.substring(0, slashIdx) else rest
        val path = if (slashIdx >= 0) rest.substring(slashIdx) else "/"
        if (authority.isEmpty() || '@' in authority) {
            throw KothlessException.EncodingException("DPoP htu authority is invalid in '$rawUri'.")
        }
        val normalizedAuthority = authority.lowercase()
        return "$scheme://$normalizedAuthority$path"
    }

    /**
     * Extracts `scheme://host[:port]` from [rawOrNormalizedUri] for per-origin `DPoP-Nonce` storage.
     */
    public fun originOf(rawOrNormalizedUri: String): String {
        val normalized = normalizeHtu(rawOrNormalizedUri)
        val schemeSep = normalized.indexOf("://")
        val pathStart = normalized.indexOf('/', schemeSep + 3)
        return if (pathStart >= 0) normalized.substring(0, pathStart) else normalized
    }
}
