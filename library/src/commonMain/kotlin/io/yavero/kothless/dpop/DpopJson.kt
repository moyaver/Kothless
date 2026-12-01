package io.yavero.kothless.dpop

import io.yavero.kothless.KothlessException

internal sealed interface JsonVal {
    data class Str(val value: String) : JsonVal
    data class Num(val value: Long) : JsonVal
    data class Bool(val value: Boolean) : JsonVal
    data object Null : JsonVal
    data class Obj(val entries: Map<String, JsonVal>) : JsonVal
    data class Arr(val items: List<JsonVal>) : JsonVal
}

internal object DpopJson {
    fun escapeString(value: String): String = buildString(value.length + 2) {
        append('"')
        for (ch in value) {
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> {
                    val code = ch.code
                    if (code < 0x20) {
                        append("\\u")
                        append(code.toString(16).padStart(4, '0'))
                    } else {
                        append(ch)
                    }
                }
            }
        }
        append('"')
    }

    fun parseObject(json: String): Map<String, JsonVal> {
        val parser = Parser(json)
        val result = parser.parseRootObject()
        parser.skipWhitespace()
        if (!parser.isAtEnd()) {
            throw KothlessException.EncodingException("Unexpected trailing characters in JSON.")
        }
        return result
    }

    private class Parser(private val src: String) {
        private var pos = 0

        fun isAtEnd(): Boolean = pos >= src.length

        fun skipWhitespace() {
            while (pos < src.length && src[pos] in charArrayOf(' ', '\t', '\r', '\n')) {
                pos++
            }
        }

        fun parseRootObject(): Map<String, JsonVal> {
            skipWhitespace()
            return parseObj().entries
        }

        private fun parseValue(): JsonVal {
            skipWhitespace()
            if (isAtEnd()) throw KothlessException.EncodingException("Unexpected end of JSON.")
            return when (val ch = src[pos]) {
                '{' -> parseObj()
                '[' -> parseArr()
                '"' -> JsonVal.Str(parseString())
                't', 'f' -> parseBool()
                'n' -> parseNull()
                '-', in '0'..'9' -> parseInteger()
                else -> throw KothlessException.EncodingException("Unexpected JSON token '$ch' at $pos.")
            }
        }

        private fun parseObj(): JsonVal.Obj {
            expect('{')
            skipWhitespace()
            val map = linkedMapOf<String, JsonVal>()
            if (peek('}')) {
                pos++
                return JsonVal.Obj(map)
            }
            while (true) {
                skipWhitespace()
                if (!peek('"')) {
                    throw KothlessException.EncodingException("Expected JSON object key at $pos.")
                }
                val key = parseString()
                if (map.containsKey(key)) {
                    throw KothlessException.EncodingException("Duplicate JSON key '$key'.")
                }
                skipWhitespace()
                expect(':')
                val value = parseValue()
                map[key] = value
                skipWhitespace()
                if (peek('}')) {
                    pos++
                    return JsonVal.Obj(map)
                }
                expect(',')
            }
        }

        private fun parseArr(): JsonVal.Arr {
            expect('[')
            skipWhitespace()
            val list = mutableListOf<JsonVal>()
            if (peek(']')) {
                pos++
                return JsonVal.Arr(list)
            }
            while (true) {
                list.add(parseValue())
                skipWhitespace()
                if (peek(']')) {
                    pos++
                    return JsonVal.Arr(list)
                }
                expect(',')
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (pos >= src.length) {
                            throw KothlessException.EncodingException("Unterminated JSON escape.")
                        }
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) {
                                    throw KothlessException.EncodingException("Truncated \\u escape.")
                                }
                                val hex = src.substring(pos, pos + 4)
                                pos += 4
                                val code = hex.toIntOrNull(16)
                                    ?: throw KothlessException.EncodingException("Invalid \\u escape '$hex'.")
                                sb.append(code.toChar())
                            }
                            else -> throw KothlessException.EncodingException("Invalid JSON escape '\\$esc'.")
                        }
                    }
                    ch.code < 0x20 -> {
                        throw KothlessException.EncodingException("Unescaped control character in JSON string.")
                    }
                    else -> sb.append(ch)
                }
            }
            throw KothlessException.EncodingException("Unterminated JSON string.")
        }

        private fun parseBool(): JsonVal.Bool =
            if (src.startsWith("true", pos)) {
                pos += 4
                JsonVal.Bool(true)
            } else if (src.startsWith("false", pos)) {
                pos += 5
                JsonVal.Bool(false)
            } else {
                throw KothlessException.EncodingException("Invalid boolean literal at $pos.")
            }

        private fun parseNull(): JsonVal.Null =
            if (src.startsWith("null", pos)) {
                pos += 4
                JsonVal.Null
            } else {
                throw KothlessException.EncodingException("Invalid null literal at $pos.")
            }

        private fun parseInteger(): JsonVal.Num {
            val start = pos
            if (src[pos] == '-') pos++
            if (pos >= src.length || src[pos] !in '0'..'9') {
                throw KothlessException.EncodingException("Invalid JSON number at $start.")
            }
            if (src[pos] == '0' && pos + 1 < src.length && src[pos + 1] in '0'..'9') {
                throw KothlessException.EncodingException("Leading zero in JSON number at $start.")
            }
            while (pos < src.length && src[pos] in '0'..'9') {
                pos++
            }
            if (pos < src.length && (src[pos] == '.' || src[pos] == 'e' || src[pos] == 'E')) {
                // Accept integral numbers serialized with `.0` if needed, or reject non-integers strictly.
                throw KothlessException.EncodingException("Expected integer JSON number at $start.")
            }
            val raw = src.substring(start, pos)
            val parsed = raw.toLongOrNull()
                ?: throw KothlessException.EncodingException("JSON integer out of Long range: '$raw'.")
            return JsonVal.Num(parsed)
        }

        private fun expect(ch: Char) {
            if (pos >= src.length || src[pos] != ch) {
                throw KothlessException.EncodingException("Expected '$ch' at position $pos.")
            }
            pos++
        }

        private fun peek(ch: Char): Boolean = pos < src.length && src[pos] == ch
    }
}
