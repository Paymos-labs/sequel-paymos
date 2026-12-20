# frozen_string_literal: true

module SequelPaymos
  # Hand-written strict RFC 8259 JSON parser designed for untrusted webhook
  # payloads and RFC 9457 Problem Details bodies.
  #
  # Rejects:
  # - Invalid UTF-8 bytes and UTF-8 BOM (0xEF 0xBB 0xBF)
  # - Duplicate object keys (checked AFTER \uXXXX escape decoding)
  # - Nesting depth > max_depth (default 32)
  # - Numeric tokens > max_number_len characters (default 64)
  # - Exponent DoS (|exponent| > 308) and leading zeros in numbers
  # - Unpaired UTF-16 surrogates (\uD800..\uDFFF)
  # - Unescaped control characters (< 0x20) and unsupported escape sequences
  # - Trailing garbage after the root value
  #
  # Preserves JSON null values as explicit nil entries inside returned Hashes
  # and Arrays.
  module StrictJSON
    DEFAULT_MAX_DEPTH = 32
    DEFAULT_MAX_NUMBER_LEN = 64
    MAX_EXPONENT_ABS = 308

    class ParseError < StandardError
      attr_reader :reason

      def initialize(reason, message)
        @reason = reason
        super(message)
      end
    end

    # Preserves raw JSON numeric lexical form so callers can distinguish exact
    # integers from floats / scientific notation without precision loss.
    NumberToken = Struct.new(:raw) do
      def integer?
        !raw.include?(".") && !raw.include?("e") && !raw.include?("E")
      end

      def to_value
        integer? ? raw.to_i : raw.to_f
      end
    end

    class Parser
      def initialize(raw_bytes, max_depth:, max_number_len:, preserve_number_tokens:)
        @src = raw_bytes
        @len = raw_bytes.bytesize
        @pos = 0
        @max_depth = max_depth
        @max_number_len = max_number_len
        @preserve_number_tokens = preserve_number_tokens
      end

      def parse_object_root
        skip_ws
        if @pos >= @len || @src.getbyte(@pos) != 123 # '{'
          raise ParseError.new(:invalid_payload, "JSON payload must be a JSON object.")
        end

        val = parse_object(1)
        skip_ws
        if @pos != @len
          raise ParseError.new(:invalid_json, "JSON body must contain a single JSON object without trailing data.")
        end

        val
      end

      private

      def skip_ws
        while @pos < @len
          b = @src.getbyte(@pos)
          if b == 32 || b == 9 || b == 10 || b == 13
            @pos += 1
          else
            break
          end
        end
      end

      def parse_value(depth)
        skip_ws
        raise ParseError.new(:invalid_json, "Unexpected end of JSON input.") if @pos >= @len

        b = @src.getbyte(@pos)
        case b
        when 123 # '{'
          parse_object(depth + 1)
        when 91 # '['
          parse_array(depth + 1)
        when 34 # '"'
          parse_string
        when 116 # 't'
          if @pos + 4 <= @len && @src.byteslice(@pos, 4) == "true"
            @pos += 4
            true
          else
            raise ParseError.new(:invalid_json, "Invalid JSON literal.")
          end
        when 102 # 'f'
          if @pos + 5 <= @len && @src.byteslice(@pos, 5) == "false"
            @pos += 5
            false
          else
            raise ParseError.new(:invalid_json, "Invalid JSON literal.")
          end
        when 110 # 'n'
          if @pos + 4 <= @len && @src.byteslice(@pos, 4) == "null"
            @pos += 4
            nil
          else
            raise ParseError.new(:invalid_json, "Invalid JSON literal.")
          end
        else
          if b == 45 || (b >= 48 && b <= 57) # '-' or '0'..'9'
            parse_number
          else
            raise ParseError.new(:invalid_json, "Unexpected JSON token.")
          end
        end
      end

      def parse_object(depth)
        if depth > @max_depth
          raise ParseError.new(:invalid_json, "JSON nesting depth exceeds limit.")
        end

        @pos += 1 # '{'
        skip_ws
        obj = {}
        if @pos < @len && @src.getbyte(@pos) == 125 # '}'
          @pos += 1
          return obj
        end

        loop do
          skip_ws
          if @pos >= @len || @src.getbyte(@pos) != 34 # '"'
            raise ParseError.new(:invalid_json, "Expected JSON string key.")
          end

          key = parse_string
          if obj.key?(key)
            raise ParseError.new(:duplicate_key, "JSON object must not contain duplicate keys.")
          end

          skip_ws
          if @pos >= @len || @src.getbyte(@pos) != 58 # ':'
            raise ParseError.new(:invalid_json, "Expected ':' after JSON object key.")
          end
          @pos += 1

          val = parse_value(depth)
          obj[key] = val # Explicitly stores nil for JSON null!

          skip_ws
          raise ParseError.new(:invalid_json, "Unterminated JSON object.") if @pos >= @len

          sep = @src.getbyte(@pos)
          if sep == 125 # '}'
            @pos += 1
            return obj
          elsif sep == 44 # ','
            @pos += 1
          else
            raise ParseError.new(:invalid_json, "Expected ',' or '}' in JSON object.")
          end
        end
      end

      def parse_array(depth)
        if depth > @max_depth
          raise ParseError.new(:invalid_json, "JSON nesting depth exceeds limit.")
        end

        @pos += 1 # '['
        skip_ws
        arr = []
        if @pos < @len && @src.getbyte(@pos) == 93 # ']'
          @pos += 1
          return arr
        end

        loop do
          arr << parse_value(depth)
          skip_ws
          raise ParseError.new(:invalid_json, "Unterminated JSON array.") if @pos >= @len

          sep = @src.getbyte(@pos)
          if sep == 93 # ']'
            @pos += 1
            return arr
          elsif sep == 44 # ','
            @pos += 1
          else
            raise ParseError.new(:invalid_json, "Expected ',' or ']' in JSON array.")
          end
        end
      end

      def parse_string
        @pos += 1 # opening '"'
        out = String.new(encoding: Encoding::UTF_8)
        chunk_start = @pos

        while @pos < @len
          b = @src.getbyte(@pos)
          if b == 34 # '"'
            if @pos > chunk_start
              slice = @src.byteslice(chunk_start, @pos - chunk_start)
              slice.force_encoding(Encoding::UTF_8)
              out << slice
            end
            @pos += 1
            return out
          elsif b < 0x20
            raise ParseError.new(:invalid_json, "Unescaped control character in JSON string.")
          elsif b == 92 # '\\'
            if @pos > chunk_start
              slice = @src.byteslice(chunk_start, @pos - chunk_start)
              slice.force_encoding(Encoding::UTF_8)
              out << slice
            end
            @pos += 1
            raise ParseError.new(:invalid_json, "Unterminated JSON escape sequence.") if @pos >= @len

            esc = @src.getbyte(@pos)
            @pos += 1
            case esc
            when 34 then out << '"'
            when 92 then out << "\\"
            when 47 then out << "/"
            when 98 then out << "\b"
            when 102 then out << "\f"
            when 110 then out << "\n"
            when 114 then out << "\r"
            when 116 then out << "\t"
            when 117 # 'u'
              cu = read_hex4
              if cu >= 0xD800 && cu <= 0xDBFF
                if @pos + 2 > @len || @src.getbyte(@pos) != 92 || @src.getbyte(@pos + 1) != 117
                  raise ParseError.new(:invalid_json, "Unpaired high UTF-16 surrogate in JSON string.")
                end
                @pos += 2
                lo = read_hex4
                if lo < 0xDC00 || lo > 0xDFFF
                  raise ParseError.new(:invalid_json, "Invalid low UTF-16 surrogate in JSON string.")
                end
                combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                out << combined
              elsif cu >= 0xDC00 && cu <= 0xDFFF
                raise ParseError.new(:invalid_json, "Unpaired low UTF-16 surrogate in JSON string.")
              else
                out << cu
              end
            else
              raise ParseError.new(:invalid_json, "Unsupported escape sequence in JSON string.")
            end
            chunk_start = @pos
          else
            @pos += 1
          end
        end

        raise ParseError.new(:invalid_json, "Unterminated JSON string.")
      end

      def read_hex4
        raise ParseError.new(:invalid_json, "Invalid \\uXXXX escape in JSON string.") if @pos + 4 > @len

        val = 0
        4.times do |i|
          b = @src.getbyte(@pos + i)
          d = if b >= 48 && b <= 57
                b - 48
              elsif b >= 97 && b <= 102
                b - 87
              elsif b >= 65 && b <= 70
                b - 55
              else
                -1
              end
          raise ParseError.new(:invalid_json, "Invalid \\uXXXX escape in JSON string.") if d < 0

          val = (val << 4) | d
        end
        @pos += 4
        val
      end

      def parse_number
        start = @pos
        if @src.getbyte(@pos) == 45 # '-'
          @pos += 1
          raise ParseError.new(:invalid_json, "Invalid JSON number.") if @pos >= @len
        end

        b = @src.getbyte(@pos)
        if b == 48 # '0'
          @pos += 1
          if @pos < @len
            nb = @src.getbyte(@pos)
            if nb >= 48 && nb <= 57
              raise ParseError.new(:invalid_json, "Leading zeros are not permitted in JSON numbers.")
            end
          end
        elsif b >= 49 && b <= 57 # '1'..'9'
          while @pos < @len
            nb = @src.getbyte(@pos)
            break unless nb >= 48 && nb <= 57

            @pos += 1
            if @pos - start > @max_number_len
              raise ParseError.new(:invalid_json, "JSON numeric token exceeds maximum length.")
            end
          end
        else
          raise ParseError.new(:invalid_json, "Invalid JSON number.")
        end

        if @pos < @len && @src.getbyte(@pos) == 46 # '.'
          @pos += 1
          frac_start = @pos
          while @pos < @len
            nb = @src.getbyte(@pos)
            break unless nb >= 48 && nb <= 57

            @pos += 1
            if @pos - start > @max_number_len
              raise ParseError.new(:invalid_json, "JSON numeric token exceeds maximum length.")
            end
          end
          if @pos == frac_start
            raise ParseError.new(:invalid_json, "JSON fraction must contain at least one digit.")
          end
        end

        if @pos < @len && (@src.getbyte(@pos) == 101 || @src.getbyte(@pos) == 69) # 'e' / 'E'
          @pos += 1
          if @pos < @len && (@src.getbyte(@pos) == 43 || @src.getbyte(@pos) == 45) # '+' / '-'
            @pos += 1
          end
          exp_start = @pos
          while @pos < @len
            nb = @src.getbyte(@pos)
            break unless nb >= 48 && nb <= 57

            @pos += 1
            if @pos - start > @max_number_len
              raise ParseError.new(:invalid_json, "JSON numeric token exceeds maximum length.")
            end
          end
          if @pos == exp_start
            raise ParseError.new(:invalid_json, "JSON exponent must contain at least one digit.")
          end

          exp_str = @src.byteslice(exp_start, @pos - exp_start).sub(/\A0+/, "")
          if exp_str.length > 3 || (!exp_str.empty? && exp_str.to_i > MAX_EXPONENT_ABS)
            raise ParseError.new(:invalid_json, "JSON numeric exponent exceeds safe bounds.")
          end
        end

        if @pos - start > @max_number_len
          raise ParseError.new(:invalid_json, "JSON numeric token exceeds maximum length.")
        end

        raw_num = @src.byteslice(start, @pos - start)
        raw_num.force_encoding(Encoding::UTF_8)
        token = NumberToken.new(raw_num)
        if !token.integer? && !StrictJSON.finite_json_float_literal?(raw_num)
          raise ParseError.new(:invalid_json, "JSON numeric value overflows finite IEEE 754 bounds.")
        end

        @preserve_number_tokens ? token : token.to_value
      end
    end

    module_function

    # Exact warning-free IEEE 754 double finiteness check (avoids Ruby -W2
    # "Float ... out of range" warnings when rejecting 9e308 / 1.8e308).
    FLOAT_MAX_SIGNIFICAND = "17976931348623158"

    def finite_json_float_literal?(raw_num)
      s = raw_num.start_with?("-") ? raw_num[1..] : raw_num
      mantissa, exp_part = s.split(/[eE]/, 2)
      exp_val = exp_part ? exp_part.to_i : 0

      int_part, frac_part = mantissa.split(".", 2)
      frac_part ||= ""

      # Find first non-zero digit to compute normalized scientific exponent.
      if int_part != "0"
        sig_digits = (int_part + frac_part).sub(/0+\z/, "")
        return true if sig_digits.empty?

        sci_exp = exp_val + int_part.length - 1
      else
        first_nz = frac_part.index(/[1-9]/)
        return true if first_nz.nil?

        sig_digits = frac_part[first_nz..].sub(/0+\z/, "")
        sci_exp = exp_val - first_nz - 1
      end

      return true if sci_exp < 308
      return false if sci_exp > 308

      # Compare normalized decimal significand against IEEE 754 Float::MAX
      # (1.7976931348623157e+308, round-to-infinity boundary ~1.7976931348623158e+308).
      padded_a = sig_digits.ljust(FLOAT_MAX_SIGNIFICAND.length, "0")
      padded_b = FLOAT_MAX_SIGNIFICAND.ljust(padded_a.length, "0")
      return false if padded_a >= padded_b

      raw_num.to_f.finite?
    end

    def parse_object(raw, max_depth: DEFAULT_MAX_DEPTH, max_number_len: DEFAULT_MAX_NUMBER_LEN,
                     preserve_number_tokens: false)
      unless raw.is_a?(String)
        raise ParseError.new(:invalid_payload, "JSON input must be a String.")
      end

      raw_bytes = raw.b
      utf8_check = raw_bytes.dup.force_encoding(Encoding::UTF_8)
      unless utf8_check.valid_encoding?
        raise ParseError.new(:invalid_utf8, "JSON body must be valid UTF-8.")
      end

      if raw_bytes.bytesize >= 3 &&
         raw_bytes.getbyte(0) == 0xEF &&
         raw_bytes.getbyte(1) == 0xBB &&
         raw_bytes.getbyte(2) == 0xBF
        raise ParseError.new(:invalid_json, "JSON payload must not contain a UTF-8 BOM.")
      end

      Parser.new(
        raw_bytes,
        max_depth: max_depth,
        max_number_len: max_number_len,
        preserve_number_tokens: preserve_number_tokens
      ).parse_object_root
    end
  end
end
