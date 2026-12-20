# frozen_string_literal: true

require "json"

module SequelPaymos
  # Guaranteed linear-time O(N) fail-closed secret redactor and terminal/log
  # control-character scrubber.
  #
  # Defeats:
  # - Paymos credentials (pk_live_, pk_test_, rk_live_, rk_test_, sk_live_,
  #   sk_test_, rs_live_, rs_test_, whsec_, wgt_)
  # - Auth schemes (HMAC-SHA256, Bearer, Basic, Token) with scoped quote-stack
  #   tracking and RFC 9110 tchar challenge-parameter guard (Basic/Bearer only)
  # - Webhook v1= hex digests
  # - ANSI CSI, OSC/DCS/SOS/PM/APC control strings, nF, VT100 \x1b7/\x1b8,
  #   2-byte ESC, 8-bit C1, C0/NUL splices, and 5-bit selective heterogeneous
  #   control-string unwrapping (with monotonic O(N) watermarks)
  # - Multi-pass escape evasion (%, \xXX, \uXXXX, \UXXXXXXXX, \u{...}, \/,
  #   odd/even backslash quote runs) bounded to 6 passes (fail-closed > 6)
  # - Linear Aho-Corasick explicit caller secret matching (including CRLF/CR/LF/
  #   1-space/2-space/JSON/RFC3986/scrubbed variants)
  module Redactor
    REDACTED = "[REDACTED]"
    DEFAULT_ELLIPSIS = "..."
    MIN_EXPLICIT_SECRET_LENGTH = 6
    MAX_CREDENTIAL_LENGTH = 256
    MAX_DECODE_PASSES = 6

    MAX_CHALLENGE_PARAM_LEN = 17
    MAX_CHALLENGE_VALUE_LEN = 128
    MAX_UNQUOTED_CHALLENGE_VAL_LEN = 64

    REPLACEMENT_CHAR = 0xFFFD

    CREDENTIAL_PREFIXES = %w[
      pk_live_ pk_test_
      rk_live_ rk_test_
      sk_live_ sk_test_
      rs_live_ rs_test_
      whsec_ wgt_
    ].freeze

    SHORT_ANCHORED_PREFIXES = %w[
      pk_ rk_ sk_ rs_ whsec_ wgt_
    ].freeze

    AUTH_PROSE_STOPWORDS = %w[
      authentication authorization basic bearer
      credentials credential token tokens
      header headers scheme signature
      signing secret verification digest
      validation setup mode access
      auth request payload mismatch
      missing invalid required failed
      error paymos expired revoked
      refreshed format type prefix
      length status
    ].each_with_object({}) { |w, h| h[w] = true }.freeze

    CHALLENGE_PARAM_NAMES = %w[
      realm charset error error_description error_uri scope
    ].each_with_object({}) { |w, h| h[w] = true }.freeze

    REDACTED_RUNES = REDACTED.codepoints.freeze
    REDACTED_UPPER = REDACTED.upcase.freeze

    # 2-byte ESC handling modes
    ESC2_NONE = 0
    ESC2_NON_IDENT = 1
    ESC2_VT100 = 2
    ESC2_NON_ALPHA = 3
    ESC2_ALL = 4

    # Control-string stripping modes
    CS_STRIP_NONE = 0
    CS_STRIP_SELECTIVE = 1
    CS_STRIP_ALL = 2

    # 5-bit control-string kind bitmask
    CS_KIND_NONE = 0
    CS_KIND_OSC  = 1 << 0 # \x1b] / 0x9D
    CS_KIND_DCS  = 1 << 1 # \x1bP / 0x90
    CS_KIND_SOS  = 1 << 2 # \x1bX / 0x98
    CS_KIND_PM   = 1 << 3 # \x1b^ / 0x9E
    CS_KIND_APC  = 1 << 4 # \x1b_ / 0x9F

    NON_APC_CS_KINDS = [CS_KIND_OSC, CS_KIND_DCS, CS_KIND_SOS, CS_KIND_PM].freeze

    QUOTE_RAW = 0
    QUOTE_DECODED = 1
    QUOTE_ESCAPED = 2

    UPPER_HEX_DIGITS = "0123456789ABCDEF"
    LOWER_HEX_DIGITS = "0123456789abcdef"

    MappedView = Struct.new(:runes, :orig_starts, :orig_ends, :bs_level, :decode_passes, :all_zero_levels, :hint_tmask)
    SeenViewEntry = Struct.new(:view, :tail_rem)
    ByteSpan = Struct.new(:start_idx, :end_idx)
    CtrlStringWatermark = Struct.new(:next_term, :term_end)
    QuoteFrame = Struct.new(:quote, :kind, :level)

    # Tracks nested raw/decoded/escaped quote parity with scoped pop semantics.
    class QuoteTracker
      def initialize(runes, orig_starts, orig_ends, bs_level)
        @runes = runes
        @orig_starts = orig_starts
        @orig_ends = orig_ends
        @bs_level = bs_level
        @pos = 0
        @stack = []
      end

      def open?(q, kind, level)
        @stack.each do |fr|
          return true if fr.quote == q && fr.kind == kind && fr.level == level
        end
        false
      end

      def toggle(q, kind, level)
        i = @stack.length - 1
        while i >= 0
          fr = @stack[i]
          if fr.quote == q && fr.kind == kind && fr.level == level
            @stack.slice!(i, @stack.length - i)
            return
          end
          i -= 1
        end
        @stack << QuoteFrame.new(q, kind, level)
      end

      def advance_to(target)
        s = @runes
        os = @orig_starts
        oe = @orig_ends
        lvl = @bs_level
        n = s.length
        target = n if target > n

        while @pos < target
          c = s[@pos]
          # Reset quote stack ONLY on raw single-byte newlines (\n / \r), NEVER
          # on JSON-decoded \n inside string literals (oe[pos] - os[pos] > 1).
          if c == 10 || c == 13
            if os.nil? || oe.nil? || (oe[@pos] - os[@pos] == 1)
              @stack.clear
            end
            @pos += 1
            next
          end

          if c == 92 # '\\'
            bs_start = @pos
            @pos += 1 while @pos < n && s[@pos] == 92
            k = @pos - bs_start
            if k.odd? && @pos < n
              escaped_char = s[@pos]
              if escaped_char == 34 || escaped_char == 39 # '"' or '\''
                esc_lvl = Redactor.escaped_backslash_level(k)
                if escaped_char == 39 && Redactor.english_contraction_at?(s, @pos)
                  @pos += 1
                  next
                end
                if escaped_char == 39 && !open?(39, QUOTE_ESCAPED, esc_lvl) &&
                   Redactor.english_plural_possessive_at?(s, @pos)
                  @pos += 1
                  next
                end
                toggle(escaped_char, QUOTE_ESCAPED, esc_lvl)
              end
              @pos += 1
            end
            next
          end

          if c == 34 || c == 39 # '"' or '\''
            dl = lvl.nil? ? 0 : lvl[@pos]
            kind = dl > 0 ? QUOTE_DECODED : QUOTE_RAW
            if c == 39 && Redactor.english_contraction_at?(s, @pos)
              @pos += 1
              next
            end
            if c == 39 && !open?(39, kind, dl) && Redactor.english_plural_possessive_at?(s, @pos)
              @pos += 1
              next
            end
            toggle(c, kind, dl)
          end

          @pos += 1
        end
      end
    end

    # Linear-time O(N + sum|P| + matches) Aho-Corasick automaton over Unicode codepoints.
    class AhoCorasick
      def initialize(patterns)
        @next = [{}]
        @fail = [0]
        @out = [nil]

        patterns.each do |pat|
          next if pat.empty?

          cur = 0
          pat.each do |r|
            nxt = @next[cur][r]
            if nxt.nil?
              nxt = @next.length
              @next << {}
              @fail << 0
              @out << nil
              @next[cur][r] = nxt
            end
            cur = nxt
          end
          @out[cur] ||= []
          @out[cur] << pat.length
        end

        queue = []
        @next[0].each_value do |child|
          @fail[child] = 0
          queue << child
        end

        head = 0
        while head < queue.length
          u = queue[head]
          head += 1
          @next[u].each do |r, v|
            f = @fail[u]
            while f != 0 && !@next[f].key?(r)
              f = @fail[f]
            end
            nxt = @next[f][r]
            @fail[v] = (!nxt.nil? && nxt != v) ? nxt : 0
            fail_out = @out[@fail[v]]
            if fail_out
              @out[v] ||= []
              @out[v].concat(fail_out)
            end
            queue << v
          end
        end
      end

      def collect_spans(view, out_spans)
        s = view.runes
        return if s.empty?

        os = view.orig_starts
        oe = view.orig_ends
        state = 0
        next_tbl = @next
        fail_tbl = @fail
        out_tbl = @out

        i = 0
        n = s.length
        while i < n
          r = s[i]
          while state != 0 && !next_tbl[state].key?(r)
            state = fail_tbl[state]
          end
          nxt = next_tbl[state][r]
          state = nxt if nxt
          outs = out_tbl[state]
          if outs
            outs.each do |p_len|
              start_idx = i - p_len + 1
              out_spans << ByteSpan.new(os[start_idx], oe[i]) if start_idx >= 0
            end
          end
          i += 1
        end
      end
    end

    module_function

    # --- Low-level RFC 3629 UTF-8 & character predicates ---

    def decode_utf8_at(raw, i, n)
      b0 = raw.getbyte(i)
      return [b0, 1] if b0 < 0x80

      if b0 >= 0xC2 && b0 <= 0xDF
        if i + 1 < n
          b1 = raw.getbyte(i + 1)
          if (b1 & 0xC0) == 0x80
            return [((b0 & 0x1F) << 6) | (b1 & 0x3F), 2]
          end
        end
        return [REPLACEMENT_CHAR, 1]
      end

      if b0 >= 0xE0 && b0 <= 0xEF
        if i + 2 < n
          b1 = raw.getbyte(i + 1)
          b2 = raw.getbyte(i + 2)
          if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80
            cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
            if cp >= 0x0800 && !(cp >= 0xD800 && cp <= 0xDFFF)
              return [cp, 3]
            end
          end
        end
        return [REPLACEMENT_CHAR, 1]
      end

      if b0 >= 0xF0 && b0 <= 0xF4
        if i + 3 < n
          b1 = raw.getbyte(i + 1)
          b2 = raw.getbyte(i + 2)
          b3 = raw.getbyte(i + 3)
          if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80
            cp = ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)
            if cp >= 0x10000 && cp <= 0x10FFFF
              return [cp, 4]
            end
          end
        end
        return [REPLACEMENT_CHAR, 1]
      end

      [REPLACEMENT_CHAR, 1]
    end

    def ascii_alpha?(r)
      (r >= 97 && r <= 122) || (r >= 65 && r <= 90)
    end

    def ascii_lower?(r)
      r >= 97 && r <= 122
    end

    def ascii_upper?(r)
      r >= 65 && r <= 90
    end

    def ascii_digit?(r)
      r >= 48 && r <= 57
    end

    def ascii_alnum?(r)
      ascii_alpha?(r) || ascii_digit?(r)
    end

    def hex_rune?(r)
      (r >= 48 && r <= 57) || (r >= 97 && r <= 102) || (r >= 65 && r <= 70)
    end

    def hex_rune_val(r)
      if r >= 48 && r <= 57
        r - 48
      elsif r >= 97 && r <= 102
        r - 87
      elsif r >= 65 && r <= 70
        r - 55
      else
        -1
      end
    end

    def printable_ascii_only?(str)
      raw = str.b
      i = 0
      n = raw.bytesize
      while i < n
        b = raw.getbyte(i)
        return false if b < 0x21 || b > 0x7E

        i += 1
      end
      true
    end

    def disallowed_control_rune?(r)
      r <= 0x1F || (r >= 0x7F && r <= 0x9F) || r == 0x2028 || r == 0x2029
    end

    def raw_c1_sequence_byte?(b)
      b == 0x90 || b == 0x98 || b == 0x9B || b == 0x9C || b == 0x9D || b == 0x9E || b == 0x9F
    end

    def cs_kind_7bit(b)
      case b
      when 93 then CS_KIND_OSC # ']'
      when 80 then CS_KIND_DCS # 'P'
      when 88 then CS_KIND_SOS # 'X'
      when 94 then CS_KIND_PM  # '^'
      when 95 then CS_KIND_APC # '_'
      else CS_KIND_NONE
      end
    end

    def cs_kind_c1(r)
      case r
      when 0x9D then CS_KIND_OSC
      when 0x90 then CS_KIND_DCS
      when 0x98 then CS_KIND_SOS
      when 0x9E then CS_KIND_PM
      when 0x9F then CS_KIND_APC
      else CS_KIND_NONE
      end
    end

    def two_byte_ecma48_esc_byte?(b)
      return false if b < 0x30 || b > 0x7E

      b != 91 && b != 93 && b != 80 && b != 88 && b != 94 && b != 95
    end

    def ident_byte?(b)
      ascii_alpha?(b) || ascii_digit?(b) || b == 95 # '_'
    end

    def credential_delimiter?(r)
      case r
      when 34, 39, 96, 60, 62, 44, 59, 40, 41, 91, 93, 123, 125, 92, 38
        true
      else
        false
      end
    end

    def credential_body_rune?(r)
      r > 0x20 && r < 0x7F && !credential_delimiter?(r)
    end

    def auth_token_rune?(r)
      r > 0x20 && r < 0x7F && !credential_delimiter?(r)
    end

    def basic_token_rune?(r)
      ascii_alnum?(r) || r == 43 || r == 47 || r == 61 || r == 58 || r == 45 || r == 95
    end

    def auth_separator?(r)
      r == 32 || r == 9 || r == 10 || r == 13 || r == 11 || r == 12 || r == 43
    end

    def v1_whitespace?(r)
      r == 32 || r == 9 || r == 10 || r == 13 || r == 11 || r == 12
    end

    def challenge_value_bad_start?(r)
      case r
      when 32, 9, 10, 13, 44, 59, 58, 125, 93, 41, 34, 39, 92, 60, 62, 38
        true
      else
        false
      end
    end

    def challenge_after_close_ok?(r)
      case r
      when 32, 9, 10, 13, 44, 59, 41, 93, 125, 34, 39
        true
      else
        false
      end
    end

    def strict_unquoted_challenge_value?(runes, start_idx, end_idx)
      len = end_idx - start_idx
      return false if len <= 0 || len > MAX_UNQUOTED_CHALLENGE_VAL_LEN

      dots = 0
      i = start_idx
      while i < end_idx
        r = runes[i]
        if r == 46 # '.'
          dots += 1
          return false if dots >= 2
        elsif !ascii_alnum?(r)
          case r
          when 33, 35, 36, 37, 38, 39, 42, 45, 94, 95, 96, 124, 126
            # RFC 9110 tchar subset (excluding '+', ':', '/', '=')
          else
            return false
          end
        end
        i += 1
      end
      true
    end

    def starts_with_ascii_ci_runes?(runes, offset, target_lower_bytes)
      t_len = target_lower_bytes.length
      return false if offset < 0 || offset + t_len > runes.length

      k = 0
      while k < t_len
        c = runes[offset + k]
        c += 32 if c >= 65 && c <= 90
        return false if c != target_lower_bytes[k]

        k += 1
      end
      true
    end

    def starts_with_ascii_ci_bytes?(raw, offset, target_lower)
      t_len = target_lower.bytesize
      return false if offset < 0 || offset + t_len > raw.bytesize

      k = 0
      while k < t_len
        c = raw.getbyte(offset + k)
        c += 32 if c >= 65 && c <= 90
        return false if c != target_lower.getbyte(k)

        k += 1
      end
      true
    end

    def starts_with_runes?(runes, offset, target)
      t_len = target.length
      return false if offset < 0 || offset + t_len > runes.length

      k = 0
      while k < t_len
        return false if runes[offset + k] != target[k]

        k += 1
      end
      true
    end

    def contains_control_char?(str)
      return false if str.nil? || str.empty?

      raw = str.b
      n = raw.bytesize
      i = 0
      while i < n
        cp, sz = decode_utf8_at(raw, i, n)
        if cp == REPLACEMENT_CHAR && sz == 1
          b = raw.getbyte(i)
          return true if b <= 0x1F || (b >= 0x7F && b <= 0x9F)

          i += 1
          next
        end
        return true if disallowed_control_rune?(cp)

        i += sz
      end
      false
    end

    def contains_lone_surrogate?(str)
      return false if str.nil?

      raw = str.b
      utf8 = raw.dup.force_encoding(Encoding::UTF_8)
      !utf8.valid_encoding?
    end

    def contains_whitespace_or_control?(str)
      return false if str.nil? || str.empty?
      return true if contains_control_char?(str) || contains_lone_surrogate?(str)

      utf8 = str.b.force_encoding(Encoding::UTF_8)
      utf8.match?(/\p{Space}/)
    end

    # Reports whether s contains a Paymos credential prefix of length >= 3
    # (pk_, rk_, sk_, rs_, whsec_, wgt_) anchored at start-of-string or after any
    # non-ASCII-alphanumeric separator, while preserving English-word IDs such
    # as inv_orders_live_1, orders_live_1, task_live_1, inv_desk_live_1, inv_work_test_1.
    def contains_anchored_secret_prefix?(str)
      return false if str.nil? || str.bytesize < 3

      raw = str.b
      n = raw.bytesize
      i = 0
      limit = n - 3
      while i <= limit
        if i > 0 && ascii_alnum?(raw.getbyte(i - 1))
          i += 1
          next
        end
        b = raw.getbyte(i)
        if b == 112 || b == 80 || b == 114 || b == 82 || b == 115 || b == 83 || b == 119 || b == 87
          SHORT_ANCHORED_PREFIXES.each do |pref|
            return true if starts_with_ascii_ci_bytes?(raw, i, pref)
          end
        end
        i += 1
      end
      false
    end

    # --- O(N) ECMA-48 control-string & ANSI scrubbing with monotonic watermarks ---
    # Returns exclusive end index >= 0 if a terminator was found, or -1 otherwise.
    # Decodes multi-byte UTF-8 via decode_utf8_at so continuation bytes (e.g.
    # 0x9C in Ü, 0x9F in ß / 😀) are NEVER confused with raw 8-bit C1 controls.
    def scan_control_string_term_bytes(raw, bytes, n, body_start, allow_bel, wm)
      if wm && body_start <= wm.next_term
        return wm.term_end if wm.term_end >= 0
        return -1 if body_start < wm.next_term
      end

      j = body_start
      while j < n
        b = bytes[j]
        if b < 0x80
          if allow_bel && b == 0x07
            if wm
              wm.next_term = j
              wm.term_end = j + 1
            end
            return j + 1
          end
          if b == 0x1B
            if j + 1 < n && bytes[j + 1] == 92
              if wm
                wm.next_term = j
                wm.term_end = j + 2
              end
              return j + 2
            end
            if wm
              wm.next_term = j
              wm.term_end = -1
            end
            return -1
          end
          if b == 10 || b == 13
            if wm
              wm.next_term = j
              wm.term_end = -1
            end
            return -1
          end
          j += 1
          next
        end

        cp, sz = decode_utf8_at(raw, j, n)
        if sz > 1
          if cp == 0x9C
            if wm
              wm.next_term = j
              wm.term_end = j + sz
            end
            return j + sz
          end
          if cp == 0x90 || cp == 0x98 || cp == 0x9B || cp == 0x9D || cp == 0x9E || cp == 0x9F
            if wm
              wm.next_term = j
              wm.term_end = -1
            end
            return -1
          end
          j += sz
          next
        end

        # Standalone invalid byte (cp == REPLACEMENT_CHAR, sz == 1): raw 8-bit C1
        if b == 0x9C
          if wm
            wm.next_term = j
            wm.term_end = j + 1
          end
          return j + 1
        end
        if b == 0x90 || b == 0x98 || b == 0x9B || b == 0x9D || b == 0x9E || b == 0x9F
          if wm
            wm.next_term = j
            wm.term_end = -1
          end
          return -1
        end
        j += 1
      end

      if wm
        wm.next_term = n
        wm.term_end = -1
      end
      -1
    end

    def consume_csi_tail_bytes(bytes, n, start_idx, fallback)
      j = start_idx
      j += 1 while j < n && bytes[j] >= 0x30 && bytes[j] <= 0x3F
      j += 1 while j < n && bytes[j] >= 0x20 && bytes[j] <= 0x2F
      return j + 1 if j < n && bytes[j] >= 0x40 && bytes[j] <= 0x7E

      fallback
    end

    def consume_7bit_esc_bytes(raw, bytes, n, i, osc_wm, st_wm)
      return i + 1 if i + 1 >= n

      nxt = bytes[i + 1]
      return consume_csi_tail_bytes(bytes, n, i + 2, i + 1) if nxt == 91 # '['

      kind = cs_kind_7bit(nxt)
      if kind != CS_KIND_NONE
        allow_bel = (kind == CS_KIND_OSC)
        wm = allow_bel ? osc_wm : st_wm
        end_idx = scan_control_string_term_bytes(raw, bytes, n, i + 2, allow_bel, wm)
        return end_idx >= 0 ? end_idx : i + 1
      end

      if nxt >= 0x20 && nxt <= 0x2F
        j = i + 1
        j += 1 while j < n && bytes[j] >= 0x20 && bytes[j] <= 0x2F
        return j + 1 if j < n && bytes[j] >= 0x30 && bytes[j] <= 0x7E

        return i + 1
      end

      return i + 2 if two_byte_ecma48_esc_byte?(nxt)

      i + 1
    end

    def scrub_control_chars(text)
      return "" if text.nil? || text.empty?

      raw = text.b
      bytes = raw.bytes
      n = bytes.length
      out = String.new(capacity: n, encoding: Encoding::UTF_8)
      osc_wm = CtrlStringWatermark.new(-1, -1)
      st_wm = CtrlStringWatermark.new(-1, -1)

      i = 0
      while i < n
        b = bytes[i]
        if b == 0x1B
          i = consume_7bit_esc_bytes(raw, bytes, n, i, osc_wm, st_wm)
          next
        end
        if b < 0x80
          if b == 13 && i + 1 < n && bytes[i + 1] == 10
            out << 32
            i += 2
            next
          end
          if b == 13 || b == 10 || b == 9
            out << 32
          elsif b >= 0x20 && b != 0x7F
            out << b
          end
          i += 1
          next
        end

        cp, sz = decode_utf8_at(raw, i, n)
        if cp == REPLACEMENT_CHAR && sz == 1
          if b == 0x9B
            i = consume_csi_tail_bytes(bytes, n, i + 1, i + 1)
            next
          end
          kind = cs_kind_c1(b)
          if kind != CS_KIND_NONE
            allow_bel = (kind == CS_KIND_OSC)
            wm = allow_bel ? osc_wm : st_wm
            end_idx = scan_control_string_term_bytes(raw, bytes, n, i + 1, allow_bel, wm)
            i = end_idx >= 0 ? end_idx : i + 1
            next
          end
          i += 1
          next
        end

        if cp == 0x9B
          i = consume_csi_tail_bytes(bytes, n, i + sz, i + sz)
          next
        end
        kind = cs_kind_c1(cp)
        if kind != CS_KIND_NONE
          allow_bel = (kind == CS_KIND_OSC)
          wm = allow_bel ? osc_wm : st_wm
          end_idx = scan_control_string_term_bytes(raw, bytes, n, i + sz, allow_bel, wm)
          i = end_idx >= 0 ? end_idx : i + sz
          next
        end

        if cp == 0x2028 || cp == 0x2029
          out << 32
        elsif !disallowed_control_rune?(cp)
          out << cp
        end
        i += sz
      end

      out
    end

    def mask_key(key)
      return "(not configured)" if key.nil? || key.empty?
      return "(invalid)" if contains_control_char?(key) || contains_lone_surrogate?(key)

      scrubbed = scrub_control_chars(key).strip
      return "(not configured)" if scrubbed.empty?

      raw = scrubbed.b
      CREDENTIAL_PREFIXES.each do |pref|
        if starts_with_ascii_ci_bytes?(raw, 0, pref)
          return "#{scrubbed.byteslice(0, pref.bytesize)}****"
        end
      end

      chars = scrubbed.chars
      prefix = chars.length > 4 ? chars[0, 4].join : scrubbed
      "#{prefix}****"
    end

    # --- Multi-pass O(N) escape decoder & multi-view ANSI/control builder ---

    def valid_percent_runes?(r, i)
      i + 2 < r.length && r[i] == 37 && hex_rune?(r[i + 1]) && hex_rune?(r[i + 2])
    end

    def n_hex_runes?(r, start_idx, count)
      return false if start_idx + count > r.length

      k = start_idx
      limit = start_idx + count
      while k < limit
        return false unless hex_rune?(r[k])

        k += 1
      end
      true
    end

    def parse_braced_unicode(r, brace_idx)
      n = r.length
      return [0, 0, false] if brace_idx >= n || r[brace_idx] != 123 # '{'

      p_idx = brace_idx + 1
      saw_zero = false
      while p_idx < n && r[p_idx] == 48 # '0'
        saw_zero = true
        p_idx += 1
      end
      sig_start = p_idx
      sig_digits = 0
      while p_idx < n && sig_digits < 6 && hex_rune?(r[p_idx])
        p_idx += 1
        sig_digits += 1
      end
      return [0, 0, false] if (!saw_zero && sig_digits == 0) || p_idx >= n || r[p_idx] != 125 # '}'

      val = 0
      k = sig_start
      while k < p_idx
        val = (val << 4) | hex_rune_val(r[k])
        k += 1
      end
      return [0, 0, false] if val > 0x10FFFF

      [p_idx, val, true]
    end

    def parse_8hex_unicode(r, start_idx)
      return [0, false] unless n_hex_runes?(r, start_idx, 8)

      val = 0
      k = start_idx
      limit = start_idx + 8
      while k < limit
        val = (val << 4) | hex_rune_val(r[k])
        k += 1
      end
      return [0, false] if val > 0x10FFFF

      [val, true]
    end

    def json_control_escape(r)
      case r
      when 110 then 10 # 'n' -> \n
      when 114 then 13 # 'r' -> \r
      when 116 then 9  # 't' -> \t
      when 98  then 8  # 'b' -> \b
      when 102 then 12 # 'f' -> \f
      end
    end

    def non_quote_backslash_escape_target?(r, idx)
      return false if idx >= r.length

      nxt = r[idx]
      return true if nxt == 47 # '/'
      return true unless json_control_escape(nxt).nil?
      return true if (nxt == 120 || nxt == 88) && n_hex_runes?(r, idx + 1, 2) # x/X

      if nxt == 85 # 'U'
        _, ok = parse_8hex_unicode(r, idx + 1)
        return true if ok
      end
      if nxt == 117 || nxt == 85 # u/U
        return true if n_hex_runes?(r, idx + 1, 4)

        _, _, ok = parse_braced_unicode(r, idx + 1)
        return true if ok
      end
      false
    end

    def has_decodable_escape?(r)
      n = r.length
      i = 0
      while i < n
        ch = r[i]
        return true if ch == 37 && valid_percent_runes?(r, i) # '%'

        if ch == 92 # '\\'
          bs_start = i
          i += 1 while i < n && r[i] == 92
          k = i - bs_start
          return false if i >= n

          nxt = r[i]
          if nxt == 34 || nxt == 39
            return true if k.odd?
          elsif non_quote_backslash_escape_target?(r, i)
            return true
          end
          next
        end
        i += 1
      end
      false
    end

    def build_initial_view(text)
      raw = text.b
      n = raw.bytesize
      if text.ascii_only?
        runes = raw.bytes
        starts = Array.new(n) { |idx| idx }
        ends = Array.new(n) { |idx| idx + 1 }
        levels = Array.new(n, 0)
        return MappedView.new(runes, starts, ends, levels, 0, true)
      end

      bytes = raw.bytes
      runes = []
      starts = []
      ends = []
      levels = []

      i = 0
      while i < n
        b = bytes[i]
        if b < 0x80
          runes << b
          starts << i
          ends << (i + 1)
          levels << 0
          i += 1
          next
        end
        cp, sz = decode_utf8_at(raw, i, n)
        if cp == REPLACEMENT_CHAR && sz == 1 && raw_c1_sequence_byte?(b)
          cp = b
        end
        runes << cp
        starts << i
        ends << (i + sz)
        levels << 0
        i += sz
      end

      MappedView.new(runes, starts, ends, levels, 0, true)
    end

    def control_affecting_prev?(out_runes)
      return false if out_runes.empty?

      prev = out_runes[-1]
      prev == 0x1B || prev == 0x9B || prev == 91 || (prev >= 0x20 && prev <= 0x3F)
    end

    def control_affecting_emitted?(cp)
      cp <= 0x1F || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F) || cp == REPLACEMENT_CHAR
    end

    BACKSLASH_NEXT_INTERESTING = begin
      tbl = Array.new(128, false)
      [92, 34, 39, 117, 85, 120, 88, 47, 110, 114, 116, 98, 102].each { |c| tbl[c] = true }
      tbl.freeze
    end

    CRED_FIRST_BYTE = begin
      tbl = Array.new(128, false)
      [112, 80, 114, 82, 115, 83, 119, 87].each { |c| tbl[c] = true }
      tbl.freeze
    end

    CRED_SECOND_BYTE = begin
      tbl = Array.new(128, false)
      [107, 75, 115, 83, 104, 72, 103, 71].each { |c| tbl[c] = true }
      tbl.freeze
    end

    def decode_one_mapped_pass(view, pass_num)
      s = view.runes
      in_starts = view.orig_starts
      in_ends = view.orig_ends
      in_levels = view.bs_level
      n = s.length
      bs_tbl = BACKSLASH_NEXT_INTERESTING

      out_runes = []
      out_starts = []
      out_ends = []
      out_levels = []
      changed = false
      ctrl_changed = false
      all_zero = view.all_zero_levels

      i = 0
      while i < n
        plain_start = i
        while i < n
          ch = s[i]
          break if ch == 37 || (ch == 92 && i + 1 < n && s[i + 1] < 128 && bs_tbl[s[i + 1]])

          i += 1
        end
        if i > plain_start
          rlen = i - plain_start
          if rlen == 1
            out_runes << s[plain_start]
            out_starts << in_starts[plain_start]
            out_ends << in_ends[plain_start]
            out_levels << in_levels[plain_start]
          else
            out_runes.concat(s[plain_start, rlen])
            out_starts.concat(in_starts[plain_start, rlen])
            out_ends.concat(in_ends[plain_start, rlen])
            out_levels.concat(in_levels[plain_start, rlen])
          end
          break if i >= n
        end

        ch = s[i]
        if ch == 92 # '\\'
          # 1. Backslash runs before quotes (handles k=1, 3, 5, 11, ... cleanly)
          bs_end = i
          bs_end += 1 while bs_end < n && s[bs_end] == 92
          k = bs_end - i
          if bs_end < n && (s[bs_end] == 34 || s[bs_end] == 39)
            if k.even?
              t = i
              while t < bs_end
                out_runes << s[t]
                out_starts << in_starts[t]
                out_ends << in_ends[t]
                out_levels << in_levels[t]
                t += 1
              end
              i = bs_end
              next
            end
            ctrl_changed = true if !ctrl_changed && control_affecting_prev?(out_runes)
            if (k % 4) == 1
              lit_pairs = (k - 1) / 2
              m = 0
              while m < lit_pairs
                out_runes << 92
                out_starts << in_starts[i + m * 2]
                out_ends << in_ends[i + m * 2 + 1]
                out_levels << 0
                m += 1
              end
              out_runes << s[bs_end]
              out_starts << in_starts[bs_end - 1]
              out_ends << in_ends[bs_end]
              out_levels << pass_num
              all_zero = false
              changed = true
              i = bs_end + 1
              next
            end
            new_count = (k - 1) / 2
            m = 0
            while m < new_count
              st = in_starts[i + m * 2]
              en = (m == new_count - 1) ? in_ends[bs_end - 1] : in_ends[i + m * 2 + 1]
              out_runes << 92
              out_starts << st
              out_ends << en
              out_levels << 0
              m += 1
            end
            changed = true
            i = bs_end
            next
          end

          if k >= 2
            if bs_end < n && non_quote_backslash_escape_target?(s, bs_end)
              ctrl_changed = true if !ctrl_changed && control_affecting_prev?(out_runes)
              out_runes << 92
              out_starts << in_starts[i]
              out_ends << in_ends[i + 1]
              out_levels << 0
              changed = true
              i += 2
              next
            end
            t = i
            while t < bs_end
              out_runes << s[t]
              out_starts << in_starts[t]
              out_ends << in_ends[t]
              out_levels << in_levels[t]
              t += 1
            end
            i = bs_end
            next
          end

          # Single backslash escapes
          if i + 1 < n
            nxt = s[i + 1]
            # 2. Braced Unicode escape \u{000...H}
            if nxt == 117 || nxt == 85
              close_idx, cp, ok = parse_braced_unicode(s, i + 2)
              if ok
                emitted = (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) ? REPLACEMENT_CHAR : cp
                if !ctrl_changed && (control_affecting_prev?(out_runes) || control_affecting_emitted?(emitted))
                  ctrl_changed = true
                end
                out_runes << emitted
                out_starts << in_starts[i]
                out_ends << in_ends[close_idx]
                out_levels << 0
                changed = true
                i = close_idx + 1
                next
              end
              # 3a. 8-hex Unicode escape \UXXXXXXXX (before 4-hex \uXXXX)
              if nxt == 85 && n_hex_runes?(s, i + 2, 8)
                cp8, ok8 = parse_8hex_unicode(s, i + 2)
                emitted = (ok8 && !(cp8 >= 0xD800 && cp8 <= 0xDFFF)) ? cp8 : REPLACEMENT_CHAR
                if !ctrl_changed && (control_affecting_prev?(out_runes) || control_affecting_emitted?(emitted))
                  ctrl_changed = true
                end
                out_runes << emitted
                out_starts << in_starts[i]
                out_ends << in_ends[i + 9]
                out_levels << 0
                changed = true
                i += 10
                next
              end
              # 3b. 4-hex Unicode escape \uXXXX (combining valid UTF-16 surrogate pairs)
              if n_hex_runes?(s, i + 2, 4)
                cu = (hex_rune_val(s[i + 2]) << 12) |
                     (hex_rune_val(s[i + 3]) << 8) |
                     (hex_rune_val(s[i + 4]) << 4) |
                     hex_rune_val(s[i + 5])
                if cu >= 0xD800 && cu <= 0xDBFF &&
                   i + 11 < n && s[i + 6] == 92 && (s[i + 7] == 117 || s[i + 7] == 85) && n_hex_runes?(s, i + 8, 4)
                  lo = (hex_rune_val(s[i + 8]) << 12) |
                       (hex_rune_val(s[i + 9]) << 8) |
                       (hex_rune_val(s[i + 10]) << 4) |
                       hex_rune_val(s[i + 11])
                  if lo >= 0xDC00 && lo <= 0xDFFF
                    combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                    if !ctrl_changed && (control_affecting_prev?(out_runes) || control_affecting_emitted?(combined))
                      ctrl_changed = true
                    end
                    out_runes << combined
                    out_starts << in_starts[i]
                    out_ends << in_ends[i + 11]
                    out_levels << 0
                    changed = true
                    i += 12
                    next
                  end
                end
                emitted = (cu >= 0xD800 && cu <= 0xDFFF) ? REPLACEMENT_CHAR : cu
                if !ctrl_changed && (control_affecting_prev?(out_runes) || control_affecting_emitted?(emitted))
                  ctrl_changed = true
                end
                out_runes << emitted
                out_starts << in_starts[i]
                out_ends << in_ends[i + 5]
                out_levels << 0
                changed = true
                i += 6
                next
              end
            elsif (nxt == 120 || nxt == 88) && n_hex_runes?(s, i + 2, 2)
              # 4. 2-hex escape \xXX
              cp = (hex_rune_val(s[i + 2]) << 4) | hex_rune_val(s[i + 3])
              if !ctrl_changed && (control_affecting_prev?(out_runes) || control_affecting_emitted?(cp))
                ctrl_changed = true
              end
              out_runes << cp
              out_starts << in_starts[i]
              out_ends << in_ends[i + 3]
              out_levels << 0
              changed = true
              i += 4
              next
            elsif nxt == 47 # '/'
              # 5. JSON escaped slash \/
              ctrl_changed = true if !ctrl_changed && control_affecting_prev?(out_runes)
              out_runes << nxt
              out_starts << in_starts[i]
              out_ends << in_ends[i + 1]
              out_levels << 0
              changed = true
              i += 2
              next
            else
              ctrl = json_control_escape(nxt)
              unless ctrl.nil?
                ctrl_changed = true
                out_runes << ctrl
                out_starts << in_starts[i]
                out_ends << in_ends[i + 1]
                out_levels << 0
                changed = true
                i += 2
                next
              end
            end
          end
        elsif ch == 37 && valid_percent_runes?(s, i)
          # 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 / raw C1 run)
          b_val = (hex_rune_val(s[i + 1]) << 4) | hex_rune_val(s[i + 2])
          if b_val < 0x80
            if !ctrl_changed && (control_affecting_prev?(out_runes) || control_affecting_emitted?(b_val))
              ctrl_changed = true
            end
            out_runes << b_val
            out_starts << in_starts[i]
            out_ends << in_ends[i + 2]
            out_levels << 0
            changed = true
            i += 3
            next
          end
          ctrl_changed = true if !ctrl_changed && control_affecting_prev?(out_runes)
          run_start = i
          raw_bytes = String.new(encoding: Encoding::BINARY)
          while i < n && valid_percent_runes?(s, i)
            bv = (hex_rune_val(s[i + 1]) << 4) | hex_rune_val(s[i + 2])
            break if bv < 0x80

            raw_bytes << bv
            i += 3
          end
          span_start = in_starts[run_start]
          span_end = in_ends[i - 1]
          bi = 0
          rb_len = raw_bytes.bytesize
          while bi < rb_len
            dr, dsz = decode_utf8_at(raw_bytes, bi, rb_len)
            if dr == REPLACEMENT_CHAR && dsz == 1
              rb = raw_bytes.getbyte(bi)
              dr = rb if raw_c1_sequence_byte?(rb)
            end
            ctrl_changed = true if !ctrl_changed && control_affecting_emitted?(dr)
            out_runes << dr
            out_starts << span_start
            out_ends << span_end
            out_levels << 0
            bi += dsz
          end
          changed = true
          next
        end

        out_runes << ch
        out_starts << in_starts[i]
        out_ends << in_ends[i]
        out_levels << in_levels[i]
        i += 1
      end

      [MappedView.new(out_runes, out_starts, out_ends, out_levels, pass_num, all_zero), changed, ctrl_changed]
    end

    def view_control_flags(view)
      s = view.runes
      n = s.length
      has_ansi = false
      has_non_ansi_ctrl = false
      has_esc = false
      has_esc2_ident = false
      has_esc2_78 = false
      has_esc2_other_digit = false
      has_esc2_alpha = false
      cs_mask = CS_KIND_NONE
      ctrl_count = 0
      crlf_count = 0

      i = 0
      while i < n
        r = s[i]
        if r == 0x1B
          has_ansi = true
          has_esc = true
          ctrl_count += 1
          if i + 1 < n
            nxt = s[i + 1]
            if nxt < 0x80
              k = cs_kind_7bit(nxt)
              if k != CS_KIND_NONE
                cs_mask |= k
              elsif two_byte_ecma48_esc_byte?(nxt) && ident_byte?(nxt)
                has_esc2_ident = true
                if nxt == 55 || nxt == 56 # '7' or '8'
                  has_esc2_78 = true
                elsif nxt >= 48 && nxt <= 57 # '0'..'6','9'
                  has_esc2_other_digit = true
                else
                  has_esc2_alpha = true
                end
              end
            end
          end
        elsif r == 0x9B || r == 0x90 || r == 0x98 || r == 0x9D || r == 0x9E || r == 0x9F
          has_ansi = true
          ctrl_count += 1
          k = cs_kind_c1(r)
          cs_mask |= k if k != CS_KIND_NONE
        elsif r == 10 || r == 13
          crlf_count += 1
        elsif r == REPLACEMENT_CHAR || r == 0x7F || (r >= 0x80 && r <= 0x9F) ||
              (r <= 0x1F && r != 9)
          has_non_ansi_ctrl = true
          ctrl_count += 1
        end
        i += 1
      end
      [has_ansi, has_non_ansi_ctrl, has_esc, has_esc2_ident, has_esc2_78, has_esc2_other_digit, has_esc2_alpha, cs_mask, ctrl_count, crlf_count]
    end

    def scan_control_string_term_runes(s, body_start, allow_bel, wm)
      n = s.length
      if wm && body_start <= wm.next_term
        return wm.term_end if wm.term_end >= 0
        return -1 if body_start < wm.next_term
      end

      j = body_start
      while j < n
        c = s[j]
        if (allow_bel && c == 0x07) || c == 0x9C
          if wm
            wm.next_term = j
            wm.term_end = j + 1
          end
          return j + 1
        end
        if c == 0x1B
          if j + 1 < n && s[j + 1] == 92
            if wm
              wm.next_term = j
              wm.term_end = j + 2
            end
            return j + 2
          end
          if wm
            wm.next_term = j
            wm.term_end = -1
          end
          return -1
        end
        if c == 0x90 || c == 0x98 || c == 0x9B || c == 0x9D || c == 0x9E || c == 0x9F || c == 10 || c == 13
          if wm
            wm.next_term = j
            wm.term_end = -1
          end
          return -1
        end
        j += 1
      end

      if wm
        wm.next_term = n
        wm.term_end = -1
      end
      -1
    end

    # Reports whether the tail of out_runes immediately before a stripped control
    # forms an incomplete %XX or \xXX/\uXXXX/\UXXXXXXXX/\u{...}/\" escape prefix
    # that could fuse with subsequent characters into a new escape sequence.
    def trailing_incomplete_escape_prefix?(out_runes)
      len = out_runes.length
      return false if len == 0

      last = out_runes[len - 1]
      return true if last == 37 || last == 92 # '%' or '\\'
      return true if len >= 2 && out_runes[len - 2] == 37 && hex_rune?(last)

      # Check up to 10 runes back for a '\\' followed only by valid escape prefix chars
      min_idx = len - 10
      min_idx = 0 if min_idx < 0
      k = len - 1
      while k >= min_idx
        c = out_runes[k]
        return true if c == 92 # '\\'
        break unless hex_rune?(c) || c == 117 || c == 85 || c == 120 || c == 88 || c == 123 # u U x X {

        k -= 1
      end
      false
    end

    # Pre-parses all ANSI/ECMA-48/splice control events in `view` ONCE in strict
    # O(N) time using monotonic watermarks, so multiple stripping modes never
    # rescan control-string terminators or clean text runs.
    #
    # Event types:
    #   0 = non-ANSI splice control (stripped iff strip_all_controls)
    #   1 = CSI / nF sequence (always skips to full_end)
    #   2 = 7-bit control string (\x1b], \x1bP, \x1bX, \x1b^, \x1b_)
    #   3 = C1 control string (0x9D, 0x90, 0x98, 0x9E, 0x9F)
    #   4 = 2-byte ECMA-48 ESC (\x1b + nb; ev_kind stores nb)
    #   5 = lone/other 0x1B (always skips 1 rune)
    ControlEvents = Struct.new(:pos, :type, :kind, :full_end)

    def preparse_control_events(view)
      s = view.runes
      n = s.length
      ev_pos = []
      ev_type = []
      ev_kind = []
      ev_full_end = []
      osc_wm = CtrlStringWatermark.new(-1, -1)
      st_wm = CtrlStringWatermark.new(-1, -1)

      i = 0
      while i < n
        r = s[i]
        if r == 0x1B
          if i + 1 >= n
            ev_pos << i
            ev_type << 5
            ev_kind << 0
            ev_full_end << (i + 1)
          else
            nxt = s[i + 1]
            if nxt == 91 # CSI \x1b[
              j = i + 2
              j += 1 while j < n && s[j] >= 0x30 && s[j] <= 0x3F
              j += 1 while j < n && s[j] >= 0x20 && s[j] <= 0x2F
              f_end = (j < n && s[j] >= 0x40 && s[j] <= 0x7E) ? (j + 1) : (i + 1)
              ev_pos << i
              ev_type << 1
              ev_kind << 0
              ev_full_end << f_end
            elsif nxt < 0x80 && (k = cs_kind_7bit(nxt)) != CS_KIND_NONE
              allow_bel = (k == CS_KIND_OSC)
              wm = allow_bel ? osc_wm : st_wm
              if i + 2 < n && s[i + 2] == 0x1B && (i + 3 >= n || s[i + 3] != 92)
                f_end = i + 1
              else
                term_end = scan_control_string_term_runes(s, i + 2, allow_bel, wm)
                f_end = term_end >= 0 ? term_end : (i + 1)
              end
              ev_pos << i
              ev_type << 2
              ev_kind << k
              ev_full_end << f_end
            elsif nxt >= 0x20 && nxt <= 0x2F # nF sequence
              j = i + 1
              j += 1 while j < n && s[j] >= 0x20 && s[j] <= 0x2F
              f_end = (j < n && s[j] >= 0x30 && s[j] <= 0x7E) ? (j + 1) : (i + 1)
              ev_pos << i
              ev_type << 1
              ev_kind << 0
              ev_full_end << f_end
            elsif nxt < 0x80 && two_byte_ecma48_esc_byte?(nxt)
              if !ident_byte?(nxt)
                ev_pos << i
                ev_type << 1
                ev_kind << 0
                ev_full_end << (i + 2)
              else
                cls = if nxt == 55 || nxt == 56 # '7' or '8'
                        1
                      elsif nxt >= 48 && nxt <= 57 # '0'..'6', '9'
                        2
                      else # ASCII alpha or '_'
                        3
                      end
                ev_pos << i
                ev_type << 4
                ev_kind << cls
                ev_full_end << (i + 2)
              end
            else
              ev_pos << i
              ev_type << 5
              ev_kind << 0
              ev_full_end << (i + 1)
            end
          end
        elsif r == 0x9B
          j = i + 1
          j += 1 while j < n && s[j] >= 0x30 && s[j] <= 0x3F
          j += 1 while j < n && s[j] >= 0x20 && s[j] <= 0x2F
          f_end = (j < n && s[j] >= 0x40 && s[j] <= 0x7E) ? (j + 1) : (i + 1)
          ev_pos << i
          ev_type << 1
          ev_kind << 0
          ev_full_end << f_end
        elsif r == 0x90 || r == 0x98 || r == 0x9D || r == 0x9E || r == 0x9F
          k = cs_kind_c1(r)
          allow_bel = (k == CS_KIND_OSC)
          wm = allow_bel ? osc_wm : st_wm
          term_end = scan_control_string_term_runes(s, i + 1, allow_bel, wm)
          f_end = term_end >= 0 ? term_end : (i + 1)
          ev_pos << i
          ev_type << 3
          ev_kind << k
          ev_full_end << f_end
        elsif r == REPLACEMENT_CHAR || r == 0x7F || (r >= 0x80 && r <= 0x9F) ||
              (r <= 0x1F && r != 10 && r != 13 && r != 9)
          ev_pos << i
          ev_type << 0
          ev_kind << 0
          ev_full_end << (i + 1)
        end
        i += 1
      end

      ControlEvents.new(ev_pos, ev_type, ev_kind, ev_full_end)
    end

    def strip_from_events(view, events, strip_all_controls, cs_mode, unwrap_kind, strip_intro_2byte, mode_2byte, check_new_esc)
      s = view.runes
      in_starts = view.orig_starts
      in_ends = view.orig_ends
      in_levels = view.bs_level
      zero_levels = view.all_zero_levels
      n = s.length

      ev_pos = events.pos
      ev_type = events.type
      ev_kind = events.kind
      ev_full_end = events.full_end
      num_ev = ev_pos.length

      esc2_strip_mask = case mode_2byte
                        when ESC2_ALL then 0b1110
                        when ESC2_NON_ALPHA then 0b0110
                        when ESC2_VT100 then 0b0010
                        else 0
                        end
      intro_delta = strip_intro_2byte ? 2 : 1

      out_runes = []
      out_starts = []
      out_ends = []
      out_levels = zero_levels ? nil : []
      changed = false
      new_escape_possible = false

      cursor = 0
      e = 0
      while e < num_ev
        pos = ev_pos[e]
        if pos < cursor
          e += 1
          next
        end

        etype = ev_type[e]
        if etype == 0 && !strip_all_controls
          e += 1
          next
        end

        if pos > cursor
          len = pos - cursor
          if zero_levels
            if len == 1
              out_runes << s[cursor]
              out_starts << in_starts[cursor]
              out_ends << in_ends[cursor]
            elsif len <= 16
              j = cursor
              while j < pos
                out_runes << s[j]
                out_starts << in_starts[j]
                out_ends << in_ends[j]
                j += 1
              end
            else
              out_runes.concat(s[cursor, len])
              out_starts.concat(in_starts[cursor, len])
              out_ends.concat(in_ends[cursor, len])
            end
          elsif len == 1
            out_runes << s[cursor]
            out_starts << in_starts[cursor]
            out_ends << in_ends[cursor]
            out_levels << in_levels[cursor]
          elsif len <= 16
            j = cursor
            while j < pos
              out_runes << s[j]
              out_starts << in_starts[j]
              out_ends << in_ends[j]
              out_levels << in_levels[j]
              j += 1
            end
          else
            out_runes.concat(s[cursor, len])
            out_starts.concat(in_starts[cursor, len])
            out_ends.concat(in_ends[cursor, len])
            out_levels.concat(in_levels[cursor, len])
          end
        end

        changed = true
        if check_new_esc && !new_escape_possible && trailing_incomplete_escape_prefix?(out_runes)
          new_escape_possible = true
        end

        if etype == 2 # 7-bit CS
          if cs_mode == CS_STRIP_NONE || (cs_mode == CS_STRIP_SELECTIVE && ev_kind[e] == unwrap_kind)
            cursor = pos + intro_delta
          else
            cursor = ev_full_end[e]
          end
        elsif etype == 4 # 2-byte ECMA-48 ESC before ident
          cursor = ((esc2_strip_mask >> ev_kind[e]) & 1) != 0 ? (pos + 2) : (pos + 1)
        elsif etype == 3 # C1 CS
          if cs_mode == CS_STRIP_NONE || (cs_mode == CS_STRIP_SELECTIVE && ev_kind[e] == unwrap_kind)
            cursor = pos + 1
          else
            cursor = ev_full_end[e]
          end
        else # etype 0, 1, 5
          cursor = ev_full_end[e]
        end

        e += 1
      end

      if cursor < n
        len = n - cursor
        if zero_levels
          if len <= 16
            j = cursor
            while j < n
              out_runes << s[j]
              out_starts << in_starts[j]
              out_ends << in_ends[j]
              j += 1
            end
          else
            out_runes.concat(s[cursor, len])
            out_starts.concat(in_starts[cursor, len])
            out_ends.concat(in_ends[cursor, len])
          end
        elsif len <= 16
          j = cursor
          while j < n
            out_runes << s[j]
            out_starts << in_starts[j]
            out_ends << in_ends[j]
            out_levels << in_levels[j]
            j += 1
          end
        else
          out_runes.concat(s[cursor, len])
          out_starts.concat(in_starts[cursor, len])
          out_ends.concat(in_ends[cursor, len])
          out_levels.concat(in_levels[cursor, len])
        end
      end

      out_levels = Array.new(out_runes.length, 0) if zero_levels
      [MappedView.new(out_runes, out_starts, out_ends, out_levels, view.decode_passes, zero_levels), changed, new_escape_possible]
    end

    def control_events_signature(view, events)
      os = view.orig_starts
      oe = view.orig_ends
      pos = events.pos
      typ = events.type
      knd = events.kind
      fen = events.full_end
      num = pos.length
      sig = Array.new(num * 4)
      e = 0
      while e < num
        base = e * 4
        sig[base] = os[pos[e]]
        sig[base + 1] = oe[fen[e] - 1]
        sig[base + 2] = typ[e]
        sig[base + 3] = knd[e]
        e += 1
      end
      sig
    end

    def has_braced_unicode_prefix?(runes)
      n = runes.length
      i = 0
      while i + 2 < n
        if runes[i] == 92 && (runes[i + 1] == 117 || runes[i + 1] == 85) && runes[i + 2] == 123
          return true
        end
        i += 1
      end
      false
    end

    def strip_control_rune?(r)
      r == 0x1B || r == 0x7F || r == REPLACEMENT_CHAR ||
        (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != 10 && r != 13 && r != 9)
    end

    # Exact O(N) zero-allocation check for whether any strippable control rune
    # in `runes` is immediately preceded by an incomplete '%' or non-ST '\\'
    # escape prefix that could fuse into a new escape sequence when stripped.
    def has_control_adjacent_escape_prefix_runes?(runes)
      n = runes.length
      i = 0
      while i < n
        r = runes[i]
        if r == 37 # '%'
          if i + 1 < n
            nxt = runes[i + 1]
            return true if strip_control_rune?(nxt)
            return true if hex_rune?(nxt) && i + 2 < n && strip_control_rune?(runes[i + 2])
          end
        elsif r == 92 && (i == 0 || runes[i - 1] != 0x1B) # non-ST '\\'
          return true if i + 1 < n && strip_control_rune?(runes[i + 1])

          limit = i + 11
          limit = n if limit > n
          j = i + 1
          while j < limit
            c = runes[j]
            return true if c == 123 # '{' (braced Unicode escape \u{000...})
            return true if strip_control_rune?(c)
            break unless hex_rune?(c) || c == 117 || c == 85 || c == 120 || c == 88

            j += 1
          end
        end
        i += 1
      end
      false
    end

    def view_dedup_hash(v)
      [v.runes.hash, v.orig_starts.hash, v.orig_ends.hash, v.all_zero_levels ? 0 : v.bs_level.hash].hash
    end

    def same_mapped_view?(a, b)
      a.runes == b.runes &&
        a.orig_starts == b.orig_starts &&
        a.orig_ends == b.orig_ends &&
        ((a.all_zero_levels && b.all_zero_levels) || a.bs_level == b.bs_level)
    end

    def popcount5(mask)
      c = 0
      m = mask
      while m > 0
        c += (m & 1)
        m >>= 1
      end
      c
    end

    MAX_TOTAL_VIEWS = 256

    # Reports whether runes contain a non-ST escape prefix ('%' or '\\' not
    # preceded by 0x1B) that could fuse across a stripped control sequence into
    # a new escape sequence.
    def has_non_st_escape_prefix?(runes)
      n = runes.length
      i = 0
      while i < n
        r = runes[i]
        return true if r == 37 # '%'
        return true if r == 92 && (i == 0 || runes[i - 1] != 0x1B) # non-ST '\\'

        i += 1
      end
      false
    end

    def build_mapped_views(text, include_control_scrub: true, only_builtin: false)
      initial = build_initial_view(text)
      views = [initial]
      seen_hashes = {}

      lookup_seen = lambda do |v, h|
        bucket = seen_hashes[h]
        return nil unless bucket

        bucket.each do |entry|
          return entry if same_mapped_view?(entry.view, v)
        end
        nil
      end

      insert_seen = lambda do |v, h, tail_rem|
        return [:exceeded, nil] if views.length >= MAX_TOTAL_VIEWS

        entry = SeenViewEntry.new(v, tail_rem)
        (seen_hashes[h] ||= []) << entry
        views << v
        [:added, entry]
      end

      root_initial_entry = SeenViewEntry.new(initial, 0)
      seen_hashes[view_dedup_hash(initial)] = [root_initial_entry]

      # Initial multi-pass decode chain from `initial` (tracks exact tail_rem
      # and per-pass ctrl_may_have_changed flags).
      ctrl_changed_before = [false]
      raw = text.b
      if raw.include?("\\") || raw.include?("%")
        initial_entries = [root_initial_entry]
        current = initial
        pass = 1
        while pass <= MAX_DECODE_PASSES
          break unless has_decodable_escape?(current.runes)

          nxt, changed, c_chg = decode_one_mapped_pass(current, pass)
          break if !changed || nxt.runes == current.runes

          st, entry = insert_seen.call(nxt, view_dedup_hash(nxt), 0)
          return [views, true] if st == :exceeded

          initial_entries << entry
          ctrl_changed_before << c_chg
          current = nxt
          if pass == MAX_DECODE_PASSES && has_decodable_escape?(current.runes)
            probe, probe_changed, = decode_one_mapped_pass(current, pass + 1)
            return [views, true] if probe_changed && probe.runes != current.runes
          end
          pass += 1
        end
        last_ie = initial_entries.length - 1
        initial_entries.each_with_index { |ie, ii| ie.tail_rem = last_ie - ii }
      end

      # Registers a control-stripped view and, when requested, expands its
      # remaining decode budget (MAX_DECODE_PASSES - v.decode_passes) with
      # full 4-field deduplication, tail_rem cache checks, and fail-closed cap.
      register_and_decode = lambda do |v, expand_decodes|
        return false if v.runes.empty?

        base_passes = v.decode_passes
        vh = view_dedup_hash(v)
        hit = lookup_seen.call(v, vh)
        if hit
          if !hit.tail_rem.nil?
            return true if base_passes + hit.tail_rem > MAX_DECODE_PASSES

            return false
          end
          return false unless expand_decodes

          root_entry = hit
        else
          # If we are not expanding decodes yet and v still has decodable escapes,
          # leave tail_rem as nil (unexpanded) so future cache hits never undercount.
          init_rem = (expand_decodes || !has_decodable_escape?(v.runes)) ? 0 : nil
          st, root_entry = insert_seen.call(v, vh, init_rem)
          return true if st == :exceeded
          return false unless expand_decodes
        end

        remaining = MAX_DECODE_PASSES - base_passes
        chain_entries = [root_entry]
        cur = v
        step = 1
        tail_base_rem = 0
        stopped_early = false

        while step <= remaining
          unless has_decodable_escape?(cur.runes)
            stopped_early = true
            break
          end

          nxt, changed, = decode_one_mapped_pass(cur, base_passes + step)
          if !changed || nxt.runes == cur.runes
            stopped_early = true
            break
          end

          nh = view_dedup_hash(nxt)
          nxt_hit = lookup_seen.call(nxt, nh)
          if nxt_hit && !nxt_hit.tail_rem.nil?
            return true if nxt.decode_passes + nxt_hit.tail_rem > MAX_DECODE_PASSES

            tail_base_rem = nxt_hit.tail_rem + 1
            stopped_early = true
            break
          end

          if nxt_hit
            entry = nxt_hit
          else
            st, entry = insert_seen.call(nxt, nh, 0)
            return true if st == :exceeded
          end
          chain_entries << entry
          cur = nxt
          step += 1
        end

        if !stopped_early && has_decodable_escape?(cur.runes)
          probe_pass = base_passes + (remaining > 0 ? remaining : 0) + 1
          probe, probe_changed, = decode_one_mapped_pass(cur, probe_pass)
          return true if probe_changed && probe.runes != cur.runes
        end

        last_ci = chain_entries.length - 1
        chain_entries.each_with_index { |ce, ci| ce.tail_rem = (last_ci - ci) + tail_base_rem }
        false
      end

      if include_control_scrub
        base_count = views.length
        base_flags = Array.new(base_count)
        base_flags[0] = view_control_flags(views[0])
        bi = 1
        while bi < base_count
          base_flags[bi] = ctrl_changed_before[bi] ? view_control_flags(views[bi]) : base_flags[bi - 1]
          bi += 1
        end
        events_arr = Array.new(base_count)
        sig_arr = Array.new(base_count)

        # Partition 0...base_count into contiguous runs with identical exact
        # control-event signatures (orig_start, orig_end, type, kind).
        runs = []
        run_start = 0
        bi = 1
        while bi < base_count
          same_run = false
          if !ctrl_changed_before[bi] && base_flags[bi] == base_flags[bi - 1]
            same_run = true
          else
            events_arr[bi - 1] ||= preparse_control_events(views[bi - 1])
            sig_arr[bi - 1] ||= control_events_signature(views[bi - 1], events_arr[bi - 1])
            events_arr[bi] ||= preparse_control_events(views[bi])
            sig_arr[bi] ||= control_events_signature(views[bi], events_arr[bi])
            same_run = (sig_arr[bi] == sig_arr[bi - 1])
          end
          unless same_run
            runs << [run_start, bi - 1]
            run_start = bi
          end
          bi += 1
        end
        runs << [run_start, base_count - 1]

        # Scrub every pass in each contiguous event-signature run that has
        # control characters, from r_end down to r_start: r_end runs first with
        # full post-strip decode expansion, and earlier passes idx < r_end run
        # with post-strip decode expansion whenever stripping fused a new escape.
        runs.each do |r_start, r_end|
          end_flags = base_flags[r_end]
          next if !end_flags[0] && !end_flags[1]

          end_tmask = nil
          idx = r_end
          while idx >= r_start
            is_run_end = (idx == r_end)
            has_ansi, has_non_ansi_ctrl, has_esc, has_esc2_ident, has_esc2_78, has_esc2_other_digit, has_esc2_alpha, cs_mask, =
              base_flags[idx]
            if !has_ansi && !has_non_ansi_ctrl
              idx -= 1
              next
            end

            base = views[idx]
            base_has_non_st_esc = has_non_st_escape_prefix?(base.runes)
            base_has_braced_u = base_has_non_st_esc && has_braced_unicode_prefix?(base.runes)
            base_tmask = view_trigger_mask(base.runes)
            base.hint_tmask = base_tmask
            end_tmask = base_tmask if is_run_end

            base_has_ctrl_adj_esc = base_has_non_st_esc && has_control_adjacent_escape_prefix_runes?(base.runes)

            if only_builtin && base_tmask == 0
              if !base_has_non_st_esc ||
                 (is_run_end && idx == base_count - 1 && !base_has_ctrl_adj_esc) ||
                 (!is_run_end && end_tmask == 0 && !base_has_ctrl_adj_esc)
                idx -= 1
                next
              end
            end

            events = (events_arr[idx] ||= preparse_control_events(base))

            add_derived = lambda do |v, ch, new_esc_possible|
              return false unless ch

              v.hint_tmask = base_tmask
              expand = is_run_end || new_esc_possible || base_has_braced_u
              register_and_decode.call(v, expand)
            end

            emit_esc_modes = lambda do |cs_mode, unwrap_kind, strip_intro_2byte|
              v, ch, ne = strip_from_events(base, events, true, cs_mode, unwrap_kind, strip_intro_2byte, ESC2_VT100, base_has_ctrl_adj_esc)
              return true if add_derived.call(v, ch, ne)

              if has_esc2_78
                v_ni, ch_ni, ne_ni = strip_from_events(base, events, true, cs_mode, unwrap_kind, strip_intro_2byte, ESC2_NON_IDENT, base_has_ctrl_adj_esc)
                return true if add_derived.call(v_ni, ch_ni, ne_ni)
              end

              if has_esc2_other_digit
                v_na, ch_na, ne_na = strip_from_events(base, events, true, cs_mode, unwrap_kind, strip_intro_2byte, ESC2_NON_ALPHA, base_has_ctrl_adj_esc)
                return true if add_derived.call(v_na, ch_na, ne_na)
              end

              if has_esc2_alpha && cs_mode != CS_STRIP_ALL
                v_all, ch_all, ne_all = strip_from_events(base, events, true, cs_mode, unwrap_kind, strip_intro_2byte, ESC2_ALL, base_has_ctrl_adj_esc)
                return true if add_derived.call(v_all, ch_all, ne_all)
              end
              false
            end

            # Mode 1: Full ANSI strip (CSI/nF/terminated control strings/all 2-byte ESC)
            if has_ansi
              v, ch, ne = strip_from_events(base, events, false, CS_STRIP_ALL, CS_KIND_NONE, false, ESC2_ALL, base_has_ctrl_adj_esc)
              return [views, true] if add_derived.call(v, ch, ne)
            end

            # Mode 2: Full ANSI + all C0/C1/DEL/invalid controls
            if has_non_ansi_ctrl
              v, ch, ne = strip_from_events(base, events, true, CS_STRIP_ALL, CS_KIND_NONE, false, ESC2_ALL, base_has_ctrl_adj_esc)
              return [views, true] if add_derived.call(v, ch, ne)
            end

            # Modes 3a/3b/3c: Exact equivalence classes for 2-byte ESC before identifier chars
            if has_esc2_ident
              return [views, true] if emit_esc_modes.call(CS_STRIP_ALL, CS_KIND_NONE, false)
            end

            # Mode 3d (5-bit csStripSelective): APC unwrap emitting BOTH strip_intro_2byte: false & true
            if (cs_mask & CS_KIND_APC) != 0
              return [views, true] if emit_esc_modes.call(CS_STRIP_SELECTIVE, CS_KIND_APC, false)
              return [views, true] if emit_esc_modes.call(CS_STRIP_SELECTIVE, CS_KIND_APC, true)
            end

            # Heterogeneous control-string kinds (>= 2 distinct kinds)
            if popcount5(cs_mask) >= 2
              NON_APC_CS_KINDS.each do |target_kind|
                next if (cs_mask & target_kind) == 0

                return [views, true] if emit_esc_modes.call(CS_STRIP_SELECTIVE, target_kind, true)
              end
            end

            # Mode 4: Unwrap all control strings stripping 2-byte introducers
            if cs_mask != CS_KIND_NONE
              return [views, true] if emit_esc_modes.call(CS_STRIP_NONE, CS_KIND_NONE, true)
            end

            # Mode 5: Bare-ESC-only for control-string introducers
            if has_esc && cs_mask != CS_KIND_NONE
              return [views, true] if emit_esc_modes.call(CS_STRIP_NONE, CS_KIND_NONE, false)
            end

            idx -= 1
          end
        end
      end

      [views, false]
    end

    # --- Explicit secret expansion & Aho-Corasick builder ---

    def rfc3986_encode_bytes(raw_str, upper: true)
      raw = raw_str.b
      digits = upper ? UPPER_HEX_DIGITS : LOWER_HEX_DIGITS
      out = String.new(capacity: raw.bytesize, encoding: Encoding::UTF_8)
      i = 0
      n = raw.bytesize
      while i < n
        c = raw.getbyte(i)
        if (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) ||
           c == 45 || c == 95 || c == 46 || c == 126
          out << c
        else
          out << 37 << digits.getbyte(c >> 4) << digits.getbyte(c & 0x0F)
        end
        i += 1
      end
      out
    end

    def strip_splice_controls_only_string(str)
      raw = str.b
      n = raw.bytesize
      out = String.new(capacity: n, encoding: Encoding::UTF_8)
      i = 0
      while i < n
        cp, sz = decode_utf8_at(raw, i, n)
        unless cp == REPLACEMENT_CHAR || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F) ||
               (cp <= 0x1F && cp != 10 && cp != 13 && cp != 9)
          out << cp
        end
        i += sz
      end
      out
    end

    def string_to_runes_safe(str)
      raw = str.b
      n = raw.bytesize
      out = []
      i = 0
      while i < n
        cp, sz = decode_utf8_at(raw, i, n)
        if cp == REPLACEMENT_CHAR && sz == 1
          b = raw.getbyte(i)
          cp = b if raw_c1_sequence_byte?(b)
        end
        out << cp
        i += sz
      end
      out
    end

    def expand_explicit_secrets(secrets)
      return [] if secrets.nil? || secrets.empty?

      seen = {}
      add = lambda do |cand|
        return if cand.nil? || cand.empty?

        runes = string_to_runes_safe(cand)
        return if runes.length < MIN_EXPLICIT_SECRET_LENGTH

        utf8_upper = cand.b.force_encoding(Encoding::UTF_8)
        if utf8_upper.valid_encoding? && REDACTED_UPPER.include?(utf8_upper.upcase)
          return
        end

        seen[cand] ||= runes
      end

      expand_one = lambda do |base|
        return if base.nil? || base.empty?

        runes = string_to_runes_safe(base)
        return if runes.length < MIN_EXPLICIT_SECRET_LENGTH

        utf8_check = base.b.force_encoding(Encoding::UTF_8)
        if utf8_check.valid_encoding? && REDACTED_UPPER.include?(utf8_check.upcase)
          return
        end

        add.call(base)
        if utf8_check.valid_encoding?
          j_encoded = JSON.generate(utf8_check)
          if j_encoded.length >= 2
            j_str = j_encoded[1..-2]
            add.call(j_str)
            add.call(j_str.gsub("/", "\\/")) if j_str.include?("/")
          end
          add.call(utf8_check.gsub("/", "\\/")) if utf8_check.include?("/")
        end

        pct_upper = rfc3986_encode_bytes(base, upper: true)
        pct_lower = rfc3986_encode_bytes(base, upper: false)
        add.call(pct_upper)
        add.call(pct_lower)
        add.call(rfc3986_encode_bytes(pct_upper, upper: true))
      end

      secrets.each do |s|
        next unless s.is_a?(String) && !s.empty?

        variants = [s]
        s_utf8 = s.b.force_encoding(Encoding::UTF_8)
        if s_utf8.valid_encoding?
          trimmed = s_utf8.strip
          variants << trimmed if trimmed != s_utf8
          lf = s_utf8.gsub("\r\n", "\n").gsub("\r", "\n")
          if lf != s_utf8
            variants << lf
            lf_trim = lf.strip
            variants << lf_trim if lf_trim != lf
          end
          if lf.include?("\n")
            crlf = lf.gsub("\n", "\r\n")
            variants << crlf if crlf != s_utf8
            cr = lf.gsub("\n", "\r")
            variants << cr if cr != s_utf8
            one_sp = lf.gsub("\n", " ")
            if one_sp != s_utf8
              variants << one_sp
              st = one_sp.strip
              variants << st if st != one_sp
            end
            two_sp = lf.gsub("\n", "  ")
            if two_sp != s_utf8
              variants << two_sp
              st = two_sp.strip
              variants << st if st != two_sp
            end
          end
        end

        if contains_control_char?(s) || contains_lone_surrogate?(s)
          scrubbed = scrub_control_chars(s)
          if scrubbed != s
            variants << scrubbed
            st = scrubbed.strip
            variants << st if st != scrubbed
          end
          if s_utf8.valid_encoding?
            lf2 = s_utf8.gsub("\r\n", "\n").gsub("\r", "\n")
            lf_scrub = scrub_control_chars(lf2)
            if lf_scrub != lf2
              variants << lf_scrub
              st = lf_scrub.strip
              variants << st if st != lf_scrub
            end
          end
          ctrl_only = strip_splice_controls_only_string(s)
          variants << ctrl_only if ctrl_only != s
        end

        variants.each { |v| expand_one.call(v) }
      end

      seen.values.sort_by { |r| -r.length }
    end

    # --- Auth scheme, v1 hex, and credential prefix span scanners ---

    PK_LIVE = "pk_live_".bytes.freeze
    PK_TEST = "pk_test_".bytes.freeze
    RK_LIVE = "rk_live_".bytes.freeze
    RK_TEST = "rk_test_".bytes.freeze
    RS_LIVE = "rs_live_".bytes.freeze
    RS_TEST = "rs_test_".bytes.freeze
    SK_LIVE = "sk_live_".bytes.freeze
    SK_TEST = "sk_test_".bytes.freeze
    WHSEC_P = "whsec_".bytes.freeze
    WGT_P   = "wgt_".bytes.freeze

    SCHEME_BEARER = "bearer".bytes.freeze
    SCHEME_BASIC  = "basic".bytes.freeze
    SCHEME_TOKEN  = "token".bytes.freeze
    SCHEME_HMAC   = "hmac-sha256".bytes.freeze

    def match_credential_prefix_at(s, offset)
      case s[offset]
      when 112, 80 # p/P
        return 8 if starts_with_ascii_ci_runes?(s, offset, PK_LIVE) ||
                    starts_with_ascii_ci_runes?(s, offset, PK_TEST)
      when 114, 82 # r/R
        return 8 if starts_with_ascii_ci_runes?(s, offset, RK_LIVE) ||
                    starts_with_ascii_ci_runes?(s, offset, RK_TEST) ||
                    starts_with_ascii_ci_runes?(s, offset, RS_LIVE) ||
                    starts_with_ascii_ci_runes?(s, offset, RS_TEST)
      when 115, 83 # s/S
        return 8 if starts_with_ascii_ci_runes?(s, offset, SK_LIVE) ||
                    starts_with_ascii_ci_runes?(s, offset, SK_TEST)
      when 119, 87 # w/W
        return 6 if starts_with_ascii_ci_runes?(s, offset, WHSEC_P)
        return 4 if starts_with_ascii_ci_runes?(s, offset, WGT_P)
      end
      0
    end

    def redacted_placeholder_token?(s, start_idx, end_idx)
      len = end_idx - start_idx
      r_len = REDACTED_RUNES.length
      if len == r_len
        starts_with_runes?(s, start_idx, REDACTED_RUNES)
      elsif len == r_len + 1 && s[end_idx - 1] == 46
        starts_with_runes?(s, start_idx, REDACTED_RUNES)
      else
        false
      end
    end

    def auth_prose_word?(s, start_idx, end_idx)
      len = end_idx - start_idx
      return false if len <= 0

      all_lower = true
      all_upper = true
      title_case = ascii_upper?(s[start_idx])
      word = String.new(capacity: len, encoding: Encoding::UTF_8)

      i = start_idx
      while i < end_idx
        r = s[i]
        return false unless ascii_alpha?(r)

        if ascii_upper?(r)
          all_lower = false
          title_case = false if i > start_idx
          word << (r + 32)
        else
          all_upper = false
          word << r
        end
        i += 1
      end
      return false unless all_lower || all_upper || title_case

      AUTH_PROSE_STOPWORDS.key?(word)
    end

    def looks_like_bearer_token?(s, start_idx, end_idx)
      len = end_idx - start_idx
      return false if len < 4 || redacted_placeholder_token?(s, start_idx, end_idx) ||
                      auth_prose_word?(s, start_idx, end_idx)
      return true if len >= 6

      i = start_idx
      while i < end_idx
        return true unless ascii_lower?(s[i])

        i += 1
      end
      false
    end

    def looks_like_basic_token?(s, start_idx, end_idx)
      len = end_idx - start_idx
      return false if len < 4 || redacted_placeholder_token?(s, start_idx, end_idx) ||
                      auth_prose_word?(s, start_idx, end_idx)

      has_upper = false
      has_lower = false
      has_special = false
      i = start_idx
      while i < end_idx
        r = s[i]
        if ascii_upper?(r)
          has_upper = true
        elsif ascii_lower?(r)
          has_lower = true
        elsif ascii_digit?(r) || r == 43 || r == 47 || r == 61 || r == 58 || r == 45 || r == 95
          has_special = true
        else
          return false
        end
        i += 1
      end
      return true if len >= 8

      (has_upper && has_lower) || has_special
    end

    def match_auth_scheme_at(s, offset)
      case s[offset]
      when 98, 66 # b/B
        return [:bearer, 6] if starts_with_ascii_ci_runes?(s, offset, SCHEME_BEARER)
        return [:basic, 5] if starts_with_ascii_ci_runes?(s, offset, SCHEME_BASIC)
      when 116, 84 # t/T
        return [:token, 5] if starts_with_ascii_ci_runes?(s, offset, SCHEME_TOKEN)
      when 104, 72 # h/H
        return [:hmac, 11] if starts_with_ascii_ci_runes?(s, offset, SCHEME_HMAC)
      end
      [nil, 0]
    end

    def adjacent_auth_scheme?(s, pos)
      scheme, scheme_len = match_auth_scheme_at(s, pos)
      return false if scheme.nil?

      after = pos + scheme_len
      return true if after >= s.length

      ch = s[after]
      auth_separator?(ch) || ch == 58 || !auth_token_rune?(ch)
    end

    def english_contraction_at?(s, idx)
      n = s.length
      return false if idx <= 0 || idx + 1 >= n || s[idx] != 39 || !ascii_alpha?(s[idx - 1])

      word_start = idx - 1
      word_start -= 1 while word_start > 0 && ascii_alpha?(s[word_start - 1])
      word_len = idx - word_start

      # 1. Standalone o'clock / O'clock / O'CLOCK
      if word_len == 1 && (s[word_start] == 111 || s[word_start] == 79)
        if word_start == 0 || !ascii_alnum?(s[word_start - 1])
          if idx + 5 < n && (idx + 6 >= n || !ascii_alnum?(s[idx + 6]))
            tail = s[idx + 1, 5]
            return true if tail == [99, 108, 111, 99, 107] # clock
            return true if s[word_start] == 79 && tail == [67, 76, 79, 67, 75] # CLOCK
          end
        end
      end

      # 2. Standalone I'm / I'd / I've / I'll (plus uppercase I'M / I'D / I'VE / I'LL)
      if word_len == 1 && (s[word_start] == 73 || s[word_start] == 105)
        if word_start == 0 || !ascii_alnum?(s[word_start - 1])
          upper_prefix = (s[word_start] == 73)
          c1 = s[idx + 1]
          if idx + 2 >= n || !ascii_alnum?(s[idx + 2])
            return true if c1 == 109 || c1 == 100 || (upper_prefix && (c1 == 77 || c1 == 68))
          end
          if idx + 2 < n && (idx + 3 >= n || !ascii_alnum?(s[idx + 3]))
            c2 = s[idx + 2]
            return true if (c1 == 118 && c2 == 101) || (c1 == 108 && c2 == 108)
            return true if upper_prefix && ((c1 == 86 && c2 == 69) || (c1 == 76 && c2 == 76))
          end
        end
        return false
      end

      # 3. Multi-letter word contractions (>= 2 ASCII letters before apostrophe)
      return false if word_len < 2

      prev_all_upper = true
      k = word_start
      while k < idx
        unless ascii_upper?(s[k])
          prev_all_upper = false
          break
        end
        k += 1
      end

      c1 = s[idx + 1]
      if idx + 2 >= n || !ascii_alnum?(s[idx + 2])
        case c1
        when 115, 116, 109, 100 then return true # s, t, m, d
        when 83, 84, 77, 68 then return prev_all_upper # S, T, M, D
        else return false
        end
      end
      if idx + 2 < n && (idx + 3 >= n || !ascii_alnum?(s[idx + 3]))
        c2 = s[idx + 2]
        return true if (c1 == 114 && c2 == 101) || (c1 == 118 && c2 == 101) || (c1 == 108 && c2 == 108)
        return true if prev_all_upper &&
                       ((c1 == 82 && c2 == 69) || (c1 == 86 && c2 == 69) || (c1 == 76 && c2 == 76))
      end
      false
    end

    def english_plural_possessive_at?(s, idx)
      idx >= 2 && s[idx] == 39 &&
        (s[idx - 1] == 115 || s[idx - 1] == 83) &&
        ascii_alpha?(s[idx - 2]) &&
        (idx + 1 >= s.length || !ascii_alnum?(s[idx + 1]))
    end

    # Maps odd backslash run k >= 1 before a quote to its exact JSON escaping layer L = v_2(k + 1).
    def escaped_backslash_level(odd_k)
      v = odd_k + 1
      tz = 0
      while (v & 1) == 0
        v >>= 1
        tz += 1
      end
      tz
    end

    def rfc9110_challenge_param_at?(view, raw_qt, view_qt, tok_start, core_end)
      s = view.runes
      lvl = view.bs_level
      n = s.length

      limit = tok_start + MAX_CHALLENGE_PARAM_LEN + 1
      limit = core_end if limit > core_end
      eq_idx = -1
      k = tok_start
      while k < limit
        if s[k] == 61 # '='
          eq_idx = k
          break
        end
        k += 1
      end
      return false if eq_idx <= tok_start
      return false if eq_idx + 1 < n && s[eq_idx + 1] == 61

      param_name = String.new(capacity: eq_idx - tok_start, encoding: Encoding::UTF_8)
      k = tok_start
      while k < eq_idx
        c = s[k]
        return false if c >= 128

        c += 32 if c >= 65 && c <= 90
        param_name << c
        k += 1
      end
      return false unless CHALLENGE_PARAM_NAMES.key?(param_name)

      # Unquoted challenge parameter value: strict RFC 9110 tchar-only token
      if eq_idx + 1 < core_end
        return strict_unquoted_challenge_value?(s, eq_idx + 1, core_end)
      end

      return false if core_end >= n

      q = 0
      esc_lvl = 0
      dec_lvl = 0
      val_start = 0

      ch = s[core_end]
      if ch == 92 # '\\'
        bs_end = core_end
        bs_end += 1 while bs_end < n && s[bs_end] == 92
        run_k = bs_end - core_end
        if run_k.odd? && bs_end < n && (s[bs_end] == 34 || s[bs_end] == 39)
          q = s[bs_end]
          esc_lvl = escaped_backslash_level(run_k)
          val_start = bs_end + 1
        else
          return false
        end
      elsif ch == 34 || ch == 39
        q = ch
        if !lvl.nil? && lvl[core_end] > 0
          dec_lvl = lvl[core_end]
          val_start = core_end + 1
        else
          return false if raw_qt.open?(q, QUOTE_RAW, 0) || view_qt.open?(q, QUOTE_RAW, 0)

          val_start = core_end + 1
        end
      else
        return false
      end

      return false if esc_lvl > 0 && view_qt.open?(q, QUOTE_ESCAPED, esc_lvl)
      return false if dec_lvl > 0 && view_qt.open?(q, QUOTE_DECODED, dec_lvl)
      return false if val_start >= n || challenge_value_bad_start?(s[val_start])

      scan_limit = val_start + MAX_CHALLENGE_VALUE_LEN
      scan_limit = n if scan_limit > n

      found_close = -1
      after_close = -1
      p_idx = val_start

      while p_idx < scan_limit
        c = s[p_idx]
        return false if c <= 0x1F || c >= 0x7F || c == 123 || c == 125 || c == 91 || c == 93

        if esc_lvl > 0
          return false if c == q

          if c == 92
            bs_end = p_idx
            bs_end += 1 while bs_end < n && s[bs_end] == 92
            run_k = bs_end - p_idx
            if bs_end < n && s[bs_end] == q
              return false if run_k.even?

              c_lvl = escaped_backslash_level(run_k)
              if c_lvl == esc_lvl
                found_close = p_idx
                after_close = bs_end + 1
                break
              end
              return false if c_lvl < esc_lvl

              p_idx = bs_end + 1
              next
            end
            p_idx = bs_end
            p_idx += 1 if run_k.odd? && p_idx < n
            next
          end
        elsif dec_lvl > 0
          if c == q
            if !lvl.nil? && lvl[p_idx] == dec_lvl
              found_close = p_idx
              after_close = p_idx + 1
              break
            end
            return false if lvl.nil? || lvl[p_idx] < dec_lvl
          end
        else
          if c == 92
            if p_idx + 1 < n
              p_idx += 2
              next
            end
            return false
          end
          if c == q && (lvl.nil? || lvl[p_idx] == 0)
            found_close = p_idx
            after_close = p_idx + 1
            break
          end
        end
        p_idx += 1
      end

      return false if found_close <= val_start

      if after_close < n && !challenge_after_close_ok?(s[after_close])
        unless (esc_lvl > 0 || dec_lvl > 0) && s[after_close] == 92
          return false
        end
      end
      true
    end

    def collect_auth_scheme_spans(raw_view, view, out_spans)
      s = view.runes
      os = view.orig_starts
      oe = view.orig_ends
      lvl = view.bs_level
      n = s.length

      raw_qt = QuoteTracker.new(raw_view.runes, raw_view.orig_starts, raw_view.orig_ends, raw_view.bs_level)
      raw_rune_idx = 0
      raw_len = raw_view.runes.length
      raw_os = raw_view.orig_starts

      view_qt = QuoteTracker.new(s, os, oe, lvl)

      cached_run_start = -1
      cached_run_end = -1
      cached_core_end = -1
      cached_basic_last_bad = -2
      cached_basic_checked_from = -1

      i = 0
      while i < n
        c0 = s[i]
        unless c0 == 104 || c0 == 72 || c0 == 98 || c0 == 66 || c0 == 116 || c0 == 84
          i += 1
          next
        end
        if i > 0 && os[i] == oe[i - 1] && (ascii_alnum?(s[i - 1]) || s[i - 1] == 95)
          i += 1
          next
        end

        scheme, scheme_len = match_auth_scheme_at(s, i)
        if scheme.nil?
          i += 1
          next
        end

        ws_start = i + scheme_len
        ws_end = ws_start
        ws_end += 1 while ws_end < n && (auth_separator?(s[ws_end]) || s[ws_end] == 58)
        if ws_end == ws_start || ws_end >= n
          i = ws_end > i + 1 ? ws_end : i + 1
          next
        end

        quoted = (s[ws_end] == 34 || s[ws_end] == 39) && (lvl.nil? || lvl[ws_end] == 0)
        inner_start = quoted ? ws_end + 1 : ws_end
        if inner_start >= n
          i = ws_end > i + 1 ? ws_end : i + 1
          next
        end

        if adjacent_auth_scheme?(s, inner_start)
          i = inner_start
          next
        end

        if cached_run_start <= inner_start && inner_start < cached_run_end
          tok_end = cached_run_end
          core_end = cached_core_end
        else
          tok_end = inner_start
          while tok_end < n
            if starts_with_runes?(s, tok_end, REDACTED_RUNES)
              tok_end += REDACTED_RUNES.length
            elsif auth_token_rune?(s[tok_end])
              tok_end += 1
            elsif s[tok_end] == 92 && tok_end + 1 < n && s[tok_end + 1] == 47
              tok_end += 2
            else
              break
            end
          end

          core_end = tok_end
          if tok_end == n || !auth_token_rune?(s[tok_end])
            core_end -= 1 while core_end > inner_start && s[core_end - 1] == 46
          end

          cached_run_start = inner_start
          cached_run_end = tok_end
          cached_core_end = core_end
          cached_basic_last_bad = -2
          cached_basic_checked_from = core_end
        end

        if core_end > inner_start
          if !quoted && (scheme == :basic || scheme == :bearer)
            orig_byte = os[i]
            raw_rune_idx += 1 while raw_rune_idx < raw_len && raw_os[raw_rune_idx] < orig_byte
            raw_qt.advance_to(raw_rune_idx)
            view_qt.advance_to(i)
            if rfc9110_challenge_param_at?(view, raw_qt, view_qt, inner_start, core_end)
              i = ws_end > i + 1 ? ws_end : i + 1
              next
            end
          end

          should_redact = false
          case scheme
          when :basic
            if cached_basic_last_bad == -2
              found_bad = -1
              idx = core_end - 1
              while idx >= inner_start
                unless basic_token_rune?(s[idx])
                  found_bad = idx
                  break
                end
                idx -= 1
              end
              cached_basic_last_bad = found_bad
              cached_basic_checked_from = found_bad == -1 ? inner_start : found_bad
            elsif cached_basic_last_bad == -1 && inner_start < cached_basic_checked_from
              idx = cached_basic_checked_from - 1
              while idx >= inner_start
                unless basic_token_rune?(s[idx])
                  cached_basic_last_bad = idx
                  break
                end
                idx -= 1
              end
              cached_basic_checked_from = inner_start
            end

            if cached_basic_last_bad >= inner_start
              i = quoted ? inner_start : (ws_end > i + 1 ? ws_end : i + 1)
              next
            end
            should_redact = looks_like_basic_token?(s, inner_start, core_end)
          when :hmac
            has_colon = false
            idx = inner_start
            while idx < core_end
              if s[idx] == 58 # ':'
                has_colon = true
                break
              end
              idx += 1
            end
            should_redact = !redacted_placeholder_token?(s, inner_start, core_end) &&
                            !auth_prose_word?(s, inner_start, core_end) &&
                            (has_colon || (core_end - inner_start) >= 6)
          else
            should_redact = looks_like_bearer_token?(s, inner_start, core_end)
          end

          if should_redact
            out_spans << ByteSpan.new(os[inner_start], oe[core_end - 1])
            i = (quoted && tok_end < n && s[tok_end] == s[ws_end]) ? tok_end + 1 : tok_end
            next
          end
        end

        i = quoted ? inner_start : (ws_end > i + 1 ? ws_end : i + 1)
      end
    end

    def collect_v1_hex_spans(view, out_spans)
      s = view.runes
      n = s.length
      return if n < 19

      os = view.orig_starts
      oe = view.orig_ends
      limit = n - 3
      i = 0
      while i <= limit
        if (s[i] != 118 && s[i] != 86) || s[i + 1] != 49 # v/V + '1'
          i += 1
          next
        end
        if i > 0 && os[i] == oe[i - 1] && ascii_alnum?(s[i - 1])
          i += 1
          next
        end

        p_idx = i + 2
        p_idx += 1 while p_idx < n && v1_whitespace?(s[p_idx])
        if p_idx >= n || s[p_idx] != 61 # '='
          i += 2
          next
        end

        p_idx += 1
        p_idx += 1 while p_idx < n && v1_whitespace?(s[p_idx])
        quoted = p_idx < n && (s[p_idx] == 34 || s[p_idx] == 39)
        q_char = 0
        if quoted
          q_char = s[p_idx]
          p_idx += 1
        end

        hex_start = p_idx
        p_idx += 1 while p_idx < n && hex_rune?(s[p_idx])
        hex_len = p_idx - hex_start
        right_ok = (p_idx == n) || !ascii_alnum?(s[p_idx])
        if hex_len >= 64 || (hex_len >= 16 && right_ok)
          out_spans << ByteSpan.new(os[hex_start], oe[p_idx - 1])
          i = (quoted && p_idx < n && s[p_idx] == q_char) ? p_idx + 1 : p_idx
        elsif quoted
          i = hex_start
        elsif p_idx > i + 2
          i = p_idx
        else
          i += 2
        end
      end
    end

    def collect_credential_prefix_spans(view, out_spans)
      s = view.runes
      n = s.length
      return if n < 5

      os = view.orig_starts
      oe = view.orig_ends
      c1_tbl = CRED_FIRST_BYTE
      c2_tbl = CRED_SECOND_BYTE
      i = 0
      while i < n
        c0 = s[i]
        unless c0 < 128 && c1_tbl[c0]
          i += 1
          next
        end
        if i + 1 < n
          c1 = s[i + 1]
          unless c1 < 128 && c2_tbl[c1]
            i += 1
            next
          end
        end
        if i > 0 && os[i] == oe[i - 1] && ascii_alnum?(s[i - 1])
          i += 1
          next
        end

        pref_len = match_credential_prefix_at(s, i)
        if pref_len == 0
          i += 1
          next
        end

        body_start = i + pref_len
        body_end = body_start
        while body_end < n
          ch = s[body_end]
          if ch == 37 # '%'
            if valid_percent_runes?(s, body_end)
              dec_byte = (hex_rune_val(s[body_end + 1]) << 4) | hex_rune_val(s[body_end + 2])
              break if dec_byte <= 0x20 || dec_byte == 0x7F ||
                       (dec_byte < 0x80 && credential_delimiter?(dec_byte))

              body_end += 3
              next
            end
            body_end += 1
          elsif credential_body_rune?(ch)
            body_end += 1
          elsif ch == 92 && body_end + 1 < n && s[body_end + 1] == 47
            body_end += 2
          else
            break
          end
        end

        core_end = body_end
        if body_end > body_start && (body_end == n || !credential_body_rune?(s[body_end]))
          trimmed = core_end
          trimmed -= 1 while trimmed > body_start && s[trimmed - 1] == 46
          core_end = trimmed if trimmed > body_start
        end

        if core_end > body_start
          stars_start = core_end
          stars_start -= 1 while stars_start > body_start && s[stars_start - 1] == 42 # '*'
          if stars_start == body_start
            i = body_end
            next
          end
          out_spans << ByteSpan.new(os[i], oe[core_end - 1])
        end

        i = body_end > body_start ? body_end : body_start
      end
    end

    def merge_spans(spans, text_len)
      valid = []
      spans.each do |sp|
        valid << sp if sp.start_idx >= 0 && sp.start_idx < sp.end_idx && sp.end_idx <= text_len
      end
      return valid if valid.length <= 1

      valid.sort! do |a, b|
        cmp = a.start_idx <=> b.start_idx
        cmp == 0 ? (a.end_idx <=> b.end_idx) : cmp
      end

      merged = [ByteSpan.new(valid[0].start_idx, valid[0].end_idx)]
      idx = 1
      while idx < valid.length
        sp = valid[idx]
        last = merged[-1]
        if sp.start_idx <= last.end_idx
          last.end_idx = sp.end_idx if sp.end_idx > last.end_idx
        else
          merged << ByteSpan.new(sp.start_idx, sp.end_idx)
        end
        idx += 1
      end
      merged
    end

    def apply_spans(text, spans)
      raw = text.b
      merged = merge_spans(spans, raw.bytesize)
      return text if merged.empty?

      # Absorb immediately preceding raw 0x1B byte(s) so "[REDACTED]" can NEVER
      # fuse with a bare ESC into CSI "\x1b[R" during subsequent scrubbing.
      extended = merged.map do |sp|
        st = sp.start_idx
        st -= 1 while st > 0 && raw.getbyte(st - 1) == 0x1B
        ByteSpan.new(st, sp.end_idx)
      end
      merged = merge_spans(extended, raw.bytesize)

      out = String.new(capacity: raw.bytesize, encoding: Encoding::BINARY)
      cursor = 0
      merged.each do |sp|
        if sp.start_idx > cursor
          out << raw.byteslice(cursor, sp.start_idx - cursor)
        end
        out << REDACTED
        cursor = sp.end_idx
      end
      if cursor < raw.bytesize
        out << raw.byteslice(cursor, raw.bytesize - cursor)
      end

      if text.encoding == Encoding::BINARY
        out
      else
        out.force_encoding(Encoding::UTF_8)
        out.valid_encoding? ? out : out.scrub("\uFFFD")
      end
    end

    TRIGGER_BIT_BY_ASCII = begin
      tbl = Array.new(128, 0)
      tbl[95] = 1 << 0                 # '_'
      tbl[49] = 1 << 1                 # '1'
      tbl[61] = 1 << 2                 # '='
      tbl[45] = 1 << 3                 # '-'
      tbl[97] = tbl[65] = 1 << 4       # a/A
      tbl[98] = tbl[66] = 1 << 5       # b/B
      tbl[99] = tbl[67] = 1 << 6       # c/C
      tbl[101] = tbl[69] = 1 << 7      # e/E
      tbl[103] = tbl[71] = 1 << 8      # g/G
      tbl[104] = tbl[72] = 1 << 9      # h/H
      tbl[105] = tbl[73] = 1 << 10     # i/I
      tbl[107] = tbl[75] = 1 << 11     # k/K
      tbl[109] = tbl[77] = 1 << 12     # m/M
      tbl[110] = tbl[78] = 1 << 13     # n/N
      tbl[111] = tbl[79] = 1 << 14     # o/O
      tbl[112] = tbl[80] = 1 << 15     # p/P
      tbl[114] = tbl[82] = 1 << 16     # r/R
      tbl[115] = tbl[83] = 1 << 17     # s/S
      tbl[116] = tbl[84] = 1 << 18     # t/T
      tbl[118] = tbl[86] = 1 << 19     # v/V
      tbl[119] = tbl[87] = 1 << 20     # w/W
      tbl.freeze
    end

    # Computes exact necessary-condition trigger bitmask for a view:
    #   bit 0 (1): auth scheme possible (bearer: b+e+a+2*r | basic: b+a+s+i+c | token: t+o+k+e+n | hmac: h+m+a+c+-)
    #   bit 1 (2): v1= hex possible (needs v AND '1' AND '=')
    #   bit 2 (4): credential prefix possible (needs '_' AND one of p/r/s/w AND one of k/s/h/g)
    def view_trigger_mask(runes)
      tbl = TRIGGER_BIT_BY_ASCII
      m = 0
      r_seen = 0
      i = 0
      n = runes.length
      while i < n
        r = runes[i]
        if r < 128
          bit = tbl[r]
          if bit != 0
            r_seen += 1 if bit == 0x10000 # r/R
            m |= bit
          end
        end
        i += 1
      end

      mask = 0
      # bearer (b+e+a+2*r) | basic (b+a+s+i+c) | token (t+o+k+e+n) | hmac-sha256 (h+m+a+c+-)
      if (((m & 0x100B0) == 0x100B0) && r_seen >= 2) ||
         ((m & 0x20470) == 0x20470) ||
         ((m & 0x46880) == 0x46880) ||
         ((m & 0x01258) == 0x01258)
        mask |= 1
      end
      # v1= (v + '1' + '=')
      mask |= 2 if (m & 0x80006) == 0x80006
      # credential prefix ('_' + (p|r|s|w) + (k|s|h|g))
      if ((m & 1) != 0) && ((m & 0x138000) != 0) && ((m & 0x20B00) != 0)
        mask |= 4
      end
      mask
    end

    def collect_all_spans_across_views(views, ac)
      return [] if views.empty?

      raw_view = views[0]
      spans = []
      views.each do |v|
        ac&.collect_spans(v, spans)
        tmask = v.hint_tmask
        tmask = view_trigger_mask(v.runes) if tmask.nil?
        collect_auth_scheme_spans(raw_view, v, spans) if (tmask & 1) != 0
        collect_v1_hex_spans(v, spans) if (tmask & 2) != 0
        collect_credential_prefix_spans(v, spans) if (tmask & 4) != 0
      end
      spans
    end

    def redact_explicit_secrets_only(text, control_secrets)
      return text if text.nil? || text.empty? || control_secrets.empty?

      patterns = expand_explicit_secrets(control_secrets)
      return text if patterns.empty?

      ac = AhoCorasick.new(patterns)
      views, exceeded = build_mapped_views(text, include_control_scrub: true)
      return REDACTED if exceeded

      spans = []
      views.each { |v| ac.collect_spans(v, spans) }
      return text if spans.empty?

      apply_spans(text, spans)
    end

    def decode_escaped_variants(text)
      return [[], false] if text.nil? || text.empty?

      views, exceeded = build_mapped_views(text, include_control_scrub: false)
      variants = views.map do |v|
        s = String.new(capacity: v.runes.length, encoding: Encoding::UTF_8)
        v.runes.each { |cp| s << cp }
        s
      end
      [variants, exceeded]
    end

    BUILTIN_TRIGGER_RE = /[\\\%prswbthv]/in
    CTRL_OR_ESCAPE_RE = /[\x00-\x1f\x7f-\x9f\\%]/n
    CLEAN_BUILTIN_RE = /(?:pk|rk|sk|rs|whsec|wgt)_|bearer|basic|token|hmac-sha256|v1[\t\n\r\v\f ]*=/in

    def redact_secrets(text, *extra_secrets)
      return "" if text.nil? || text.empty?

      patterns = expand_explicit_secrets(extra_secrets)
      if patterns.empty?
        raw_b = text.b
        return text unless BUILTIN_TRIGGER_RE.match?(raw_b)
        if !CTRL_OR_ESCAPE_RE.match?(raw_b) && !CLEAN_BUILTIN_RE.match?(raw_b)
          return text
        end
      end

      ac = patterns.empty? ? nil : AhoCorasick.new(patterns)

      views, exceeded = build_mapped_views(text, include_control_scrub: true, only_builtin: ac.nil?)
      return REDACTED if exceeded

      spans = collect_all_spans_across_views(views, ac)
      return text if spans.empty?

      result = apply_spans(text, spans)

      check_views, check_exceeded = build_mapped_views(result, include_control_scrub: true, only_builtin: ac.nil?)
      return REDACTED if check_exceeded
      return REDACTED unless collect_all_spans_across_views(check_views, ac).empty?

      result
    end

    def sanitize_for_display(text, *extra_secrets)
      return "" if text.nil? || text.empty?

      work = text
      control_bearing = extra_secrets.select do |s|
        s.is_a?(String) && !s.empty? && (contains_control_char?(s) || contains_lone_surrogate?(s))
      end
      unless control_bearing.empty?
        work = redact_explicit_secrets_only(work, control_bearing)
      end

      work = redact_secrets(work, *extra_secrets)
      scrubbed = scrub_control_chars(work)
      redact_secrets(scrubbed, *extra_secrets).strip
    end

    def find_runes_from(haystack, needle, from_idx)
      h_len = haystack.length
      n_len = needle.length
      return -1 if n_len == 0 || from_idx < 0 || from_idx + n_len > h_len

      limit = h_len - n_len
      i = from_idx
      while i <= limit
        return i if starts_with_runes?(haystack, i, needle)

        i += 1
      end
      -1
    end

    def redact_and_truncate(text, max_chars, ellipsis = DEFAULT_ELLIPSIS, *extra_secrets)
      return "" if !max_chars.is_a?(Integer) || max_chars <= 0 || text.nil? || text.empty?

      sanitized = sanitize_for_display(text, *extra_secrets)
      runes = sanitized.codepoints
      return sanitized if runes.length <= max_chars

      safe_ellipsis = sanitize_for_display(ellipsis.to_s, *extra_secrets).codepoints
      safe_ellipsis = [] if safe_ellipsis.length > max_chars
      cut = max_chars - safe_ellipsis.length

      marker_len = REDACTED_RUNES.length
      search_pos = 0
      loop do
        found = find_runes_from(runes, REDACTED_RUNES, search_pos)
        break if found < 0 || found >= cut

        if found < cut && cut < found + marker_len
          cut = found
          break
        end
        search_pos = found + marker_len
      end

      if !safe_ellipsis.empty?
        cut -= 1 while cut > 0 && runes[cut - 1] == 32
      end

      out = String.new(capacity: max_chars, encoding: Encoding::UTF_8)
      i = 0
      while i < cut
        out << runes[i]
        i += 1
      end
      safe_ellipsis.each { |cp| out << cp }

      # Fail-closed post-concatenation check against boundary-spliced secrets
      if contains_control_char?(out) || redact_secrets(out, *extra_secrets) != out
        return max_chars >= REDACTED_RUNES.length ? REDACTED : ""
      end

      out
    end
  end
end
