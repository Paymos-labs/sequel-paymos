# frozen_string_literal: true

require "digest"
require "openssl"
require "uri"

module SequelPaymos
  # Canonical Paymos Merchant API v1 HMAC-SHA256 request signer.
  #
  # Single shared API origin for BOTH Production and Sandbox:
  #   https://api.paymos.io
  #
  # Canonical string-to-sign:
  #   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
  #
  # Where body_hash is lowercase hex SHA-256 of the exact body bytes, or EMPTY
  # STRING "" when the request has no body (never sha256("")).
  module Signer
    MAX_HTTP_METHOD_LENGTH = 32
    BASE_URL_FORBIDDEN_CHARS = '\\?#%@;{}|^<>"\'`'
    PATH_FORBIDDEN_CHARS = '?#\\;"<>{}|^`\''
    QUERY_FORBIDDEN_CHARS = '#\\{}[]|^<>"\'`'

    KeyMetadata = Struct.new(:role, :environment, :masked_key, keyword_init: true)

    # Signed request result whose #inspect and #to_s redact credentials and signatures.
    class SignedRequest
      attr_reader :timestamp, :body_sha256, :string_to_sign, :signature, :authorization, :headers

      def initialize(timestamp:, body_sha256:, string_to_sign:, signature:, authorization:, headers:)
        @timestamp = timestamp.dup.freeze
        @body_sha256 = body_sha256.dup.freeze
        @string_to_sign = string_to_sign.dup.freeze
        @signature = signature.dup.freeze
        @authorization = authorization.dup.freeze
        @headers = headers.transform_keys(&:dup).transform_values(&:dup).freeze
        freeze
      end

      def inspect
        "#<#{self.class.name} timestamp=#{@timestamp.inspect} body_sha256=#{@body_sha256.inspect} " \
          "signature=#{Redactor::REDACTED.inspect} " \
          "authorization=#{"#{Catalog::AUTHORIZATION_SCHEME_PREFIX}#{Redactor::REDACTED}".inspect}>"
      end

      alias to_s inspect
    end

    module_function

    # Returns lowercase hex SHA-256 of exact body bytes, or "" when body is empty.
    def sha256_body_hash(body)
      return "" if body.nil?

      raw = body.is_a?(String) ? body.b : body.to_s.b
      return "" if raw.bytesize == 0

      Digest::SHA256.hexdigest(raw)
    end

    # Strictly locks the Paymos Merchant API origin to https://api.paymos.io
    # (optional single trailing '/').
    #
    # Loopback HTTP origins are allowed ONLY when allow_loopback_http is
    # strictly boolean true (never truthy strings/integers), and restricted to:
    # - http://localhost[:port]
    # - canonical dotted-quad http://127.x.y.z[:port] (no octal/hex/int/shorthand)
    # - exact http://[::1][:port] (no IPv4-mapped IPv6 or expanded IPv6)
    def validate_api_base_url(raw, allow_loopback_http: false)
      unless allow_loopback_http.is_a?(TrueClass) || allow_loopback_http.is_a?(FalseClass)
        raise ValidationError, "allow_loopback_http must be a strict boolean (true or false)."
      end
      unless raw.is_a?(String) && !raw.empty? && raw.bytesize <= Catalog::MAX_URL_LENGTH
        raise ValidationError, "API base URL must be #{Catalog::CANONICAL_API_BASE_URL}."
      end
      if !Redactor.printable_ascii_only?(raw) || Redactor.contains_control_char?(raw)
        raise ValidationError, "API base URL must contain printable ASCII without whitespace or controls."
      end
      if raw.count(BASE_URL_FORBIDDEN_CHARS) > 0
        raise ValidationError,
              "API base URL must not contain userinfo, query strings, fragments, percent-escapes, or backslashes."
      end

      if raw.bytesize >= 8 && raw.byteslice(0, 8).casecmp?("https://")
        rest = raw.byteslice(8, raw.bytesize - 8)
        slash = rest.index("/")
        authority = slash ? rest.byteslice(0, slash) : rest
        path_part = slash ? rest.byteslice(slash, rest.bytesize - slash) : ""

        unless path_part.empty? || path_part == "/"
          raise ValidationError, "API base URL must be a root origin without a path prefix."
        end
        if authority.include?(":") || authority.include?("[") || authority.include?("]") || authority.end_with?(".")
          raise ValidationError, "API base URL must not specify an explicit port, trailing dot, or IP literal."
        end
        return Catalog::CANONICAL_API_BASE_URL if authority.casecmp?(Catalog::API_HOST)

        raise ValidationError, "API base URL must strictly match #{Catalog::CANONICAL_API_BASE_URL}."
      end

      if allow_loopback_http == true && raw.bytesize > 7 && raw.byteslice(0, 7).casecmp?("http://")
        rest = raw.byteslice(7, raw.bytesize - 7)
        slash = rest.index("/")
        authority = slash ? rest.byteslice(0, slash) : rest
        path_part = slash ? rest.byteslice(slash, rest.bytesize - slash) : ""

        unless path_part.empty? || path_part == "/"
          raise ValidationError, "Loopback API base URL must be a root origin without a path prefix."
        end

        normalized = normalize_strict_loopback_authority(authority)
        raise ValidationError, "Untrusted loopback API base URL rejected." if normalized.nil?

        candidate = "http://#{normalized}"
        begin
          parsed = URI.parse(candidate)
        rescue URI::InvalidURIError
          raise ValidationError, "Loopback API base URL failed structural verification."
        end

        if parsed.scheme != "http" || !parsed.userinfo.nil? ||
           !parsed.query.nil? || !parsed.fragment.nil? ||
           !(parsed.path.nil? || parsed.path.empty? || parsed.path == "/")
          raise ValidationError, "Loopback API base URL failed structural verification."
        end

        return candidate
      end

      raise ValidationError,
            "Untrusted API base URL rejected: Paymos Merchant API is locked to #{Catalog::CANONICAL_API_BASE_URL}."
    end

    def normalize_strict_loopback_authority(authority)
      return nil if authority.nil? || authority.empty?

      # Case 1: exact [::1] or [::1]:port
      if authority.start_with?("[")
        return "[::1]" if authority == "[::1]"

        if authority.start_with?("[::1]:")
          port_str = authority.delete_prefix("[::1]:")
          return "[::1]:#{port_str}" if canonical_port?(port_str)
        end
        return nil
      end

      colon = authority.index(":")
      if colon
        host = authority.byteslice(0, colon)
        port_str = authority.byteslice(colon + 1, authority.bytesize - colon - 1)
        return nil if port_str.include?(":") || !canonical_port?(port_str)
      else
        host = authority
        port_str = nil
      end

      # Case 2: localhost[:port]
      if host.casecmp?("localhost")
        return port_str ? "localhost:#{port_str}" : "localhost"
      end

      # Case 3: canonical dotted-quad 127.x.y.z[:port]
      if canonical_loopback_ipv4?(host)
        return port_str ? "#{host}:#{port_str}" : host
      end

      nil
    end

    def canonical_loopback_ipv4?(host)
      parts = host.split(".", -1)
      return false unless parts.length == 4 && parts[0] == "127"

      canonical_decimal_octet?(parts[1]) &&
        canonical_decimal_octet?(parts[2]) &&
        canonical_decimal_octet?(parts[3])
    end

    def canonical_decimal_octet?(s)
      return false if s.empty? || s.bytesize > 3
      return false if s.bytesize > 1 && s.getbyte(0) == 48 # leading zero
      return false unless s.match?(/\A[0-9]+\z/)

      val = s.to_i
      val >= 0 && val <= 255
    end

    def canonical_port?(port_str)
      return false if port_str.empty? || port_str.bytesize > 5 || port_str.getbyte(0) == 48
      return false unless port_str.match?(/\A[0-9]+\z/)

      p_val = port_str.to_i
      p_val >= 1 && p_val <= 65_535
    end

    # --- Credential validation ---

    def classify_api_key(api_key)
      unless api_key.is_a?(String) && !api_key.empty? && api_key.bytesize <= Redactor::MAX_CREDENTIAL_LENGTH
        raise SigningError, "API key must be non-empty and within maximum length."
      end
      if !Redactor.printable_ascii_only?(api_key) || api_key.include?(":")
        raise SigningError, "API key must be printable ASCII without whitespace, colons, or control characters."
      end
      if api_key.bytesize >= 4 && api_key.byteslice(0, 4).casecmp?("wgt_")
        raise SigningError, "Widget keys (wgt_*) cannot sign Merchant API requests."
      end

      if api_key.start_with?("pk_live_") && api_key.bytesize > 8
        KeyMetadata.new(role: :payment, environment: :live, masked_key: Redactor.mask_key(api_key)).freeze
      elsif api_key.start_with?("pk_test_") && api_key.bytesize > 8
        KeyMetadata.new(role: :payment, environment: :sandbox, masked_key: Redactor.mask_key(api_key)).freeze
      elsif api_key.start_with?("rk_live_") && api_key.bytesize > 8
        KeyMetadata.new(role: :payout, environment: :live, masked_key: Redactor.mask_key(api_key)).freeze
      elsif api_key.start_with?("rk_test_") && api_key.bytesize > 8
        KeyMetadata.new(role: :payout, environment: :sandbox, masked_key: Redactor.mask_key(api_key)).freeze
      else
        raise SigningError, "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_."
      end
    end

    def classify_api_secret(api_secret)
      unless api_secret.is_a?(String) && !api_secret.empty? &&
             api_secret.bytesize <= Redactor::MAX_CREDENTIAL_LENGTH &&
             !Redactor.contains_lone_surrogate?(api_secret)
        raise SigningError, "API secret must be non-empty valid UTF-8 within maximum length."
      end
      if Redactor.contains_whitespace_or_control?(api_secret) || !Redactor.printable_ascii_only?(api_secret)
        raise SigningError, "API secret must be printable ASCII without whitespace or control characters."
      end

      if api_secret.start_with?("sk_live_") && api_secret.bytesize > 8
        { payout_only: false, environment: :live }
      elsif api_secret.start_with?("sk_test_") && api_secret.bytesize > 8
        { payout_only: false, environment: :sandbox }
      elsif api_secret.start_with?("rs_live_") && api_secret.bytesize > 8
        { payout_only: true, environment: :live }
      elsif api_secret.start_with?("rs_test_") && api_secret.bytesize > 8
        { payout_only: true, environment: :sandbox }
      else
        raise SigningError,
              "API secret must use a strict lowercase prefix: sk_live_, sk_test_, rs_live_, or rs_test_."
      end
    end

    def validate_credential_pair(api_key, api_secret)
      meta = classify_api_key(api_key)
      sec = classify_api_secret(api_secret)
      if meta.environment != sec[:environment]
        raise SigningError,
              "API key and API secret environments must match (live with *_live_*, test with *_test_*)."
      end
      if sec[:payout_only] && meta.role != :payout
        raise SigningError, "Payout signing secret (rs_*) cannot be paired with a payment API key (pk_*)."
      end

      meta
    end

    # --- RFC 3986 encoding & bounded 6-pass percent-decoding ---

    def rfc3986_escape(str)
      Redactor.rfc3986_encode_bytes(str, upper: true)
    end

    def malformed_percent_escape?(str)
      raw = str.b
      n = raw.bytesize
      i = 0
      while i < n
        if raw.getbyte(i) == 37 # '%'
          return true if i + 2 >= n || !Redactor.hex_rune?(raw.getbyte(i + 1)) || !Redactor.hex_rune?(raw.getbyte(i + 2))

          i += 3
        else
          i += 1
        end
      end
      false
    end

    def percent_decode_once(str)
      return [nil, false] if malformed_percent_escape?(str)

      raw = str.b
      n = raw.bytesize
      out = String.new(capacity: n, encoding: Encoding::BINARY)
      i = 0
      while i < n
        b = raw.getbyte(i)
        if b == 37 # '%'
          hi = Redactor.hex_rune_val(raw.getbyte(i + 1))
          lo = Redactor.hex_rune_val(raw.getbyte(i + 2))
          out << ((hi << 4) | lo)
          i += 3
        else
          out << b
          i += 1
        end
      end
      out.force_encoding(Encoding::UTF_8)
      return [nil, false] unless out.valid_encoding?

      [out, true]
    end

    def decode_percent_fixed_point(str, max_passes: Catalog::MAX_PERCENT_DECODE_PASSES)
      forms = [str]
      cur = str
      max_passes.times do
        nxt, ok = percent_decode_once(cur)
        return [nil, false] unless ok
        return [forms, true] if nxt == cur

        forms << nxt
        cur = nxt
      end
      final_check, ok = percent_decode_once(cur)
      return [nil, false] if !ok || final_check != cur

      [forms, true]
    end

    # --- Path & route/role/environment enforcement ---

    def dot_segment?(path)
      path.split("/", -1).any? { |seg| seg == "." || seg == ".." }
    end

    def route_prefix?(lower_path, prefix)
      norm = (lower_path.length > 1 && lower_path.end_with?("/")) ? lower_path[0..-2] : lower_path
      norm == prefix || norm.start_with?("#{prefix}/")
    end

    def validate_api_path(path)
      unless path.is_a?(String) && !path.empty? && path.bytesize <= Catalog::MAX_URL_LENGTH &&
             path.start_with?("/") && !path.include?("//")
        raise SigningError, "Request path must start with '/' and must not contain empty interior segments."
      end
      unless Redactor.printable_ascii_only?(path)
        raise SigningError, "Request path must contain printable ASCII without whitespace or control characters."
      end
      if path.count(PATH_FORBIDDEN_CHARS) > 0
        raise SigningError, "Request path contains disallowed characters."
      end
      if malformed_percent_escape?(path)
        raise SigningError, "Request path contains malformed percent-encoding."
      end

      full_forms, ok = decode_percent_fixed_point(path)
      unless ok
        raise SigningError, "Request path contains malformed or excessively nested percent-encoding."
      end

      full_forms.each do |form|
        if form.include?("//") || form.count(';?#\\') > 0 || dot_segment?(form) || Redactor.contains_control_char?(form)
          raise SigningError, "Request path failed multi-pass normalization validation."
        end
        if Redactor.contains_anchored_secret_prefix?(form)
          raise SigningError, "Request path must not contain Paymos credential prefixes."
        end
      end

      path.split("/", -1).each do |seg|
        forms, seg_ok = decode_percent_fixed_point(seg)
        unless seg_ok
          raise SigningError, "Request path segment contains malformed or excessively nested percent-encoding."
        end

        forms.each do |form|
          if form == "." || form == ".." || form.count('/\\;?#') > 0 || Redactor.contains_control_char?(form)
            raise SigningError, "Request path segment contains disallowed percent-encoded characters."
          end
          if Redactor.contains_anchored_secret_prefix?(form)
            raise SigningError, "Request path segment must not contain Paymos credential prefixes."
          end
        end
      end

      path
    end

    def unsigned_time_route?(path)
      clean = validate_api_path(path)
      forms, ok = decode_percent_fixed_point(clean)
      raise SigningError, "Request path failed percent-decoding validation." unless ok && !forms.empty?

      forms.any? do |form|
        lower = form.downcase
        route_prefix?(lower, "/v1/time") || route_prefix?(lower, "/v1/sandbox/time")
      end
    end

    def validate_key_for_route(meta, path)
      clean = validate_api_path(path)
      forms, ok = decode_percent_fixed_point(clean)
      raise SigningError, "Request path failed percent-decoding validation." unless ok && !forms.empty?

      forms.each do |form|
        lower = form.downcase
        if route_prefix?(lower, "/v1/time") || route_prefix?(lower, "/v1/sandbox/time")
          raise SigningError, "System time endpoints (/v1/time and /v1/sandbox/time) are unsigned and must not be signed."
        end
        if route_prefix?(lower, "/v1/sandbox") && meta.environment != :sandbox
          raise SigningError, "Sandbox routes require test credentials (pk_test_* / rk_test_*)."
        end
      end

      decoded = forms[-1].downcase
      if route_prefix?(decoded, "/v1/balances") ||
         route_prefix?(decoded, "/v1/withdrawals") ||
         route_prefix?(decoded, "/v1/sandbox/balances") ||
         route_prefix?(decoded, "/v1/sandbox/withdrawals")
        if meta.role != :payout
          raise SigningError, "Balances and withdrawals routes require a payout key (rk_live_* / rk_test_*)."
        end
      elsif route_prefix?(decoded, "/v1/invoices") ||
            route_prefix?(decoded, "/v1/refunds") ||
            route_prefix?(decoded, "/v1/payment-channels") ||
            route_prefix?(decoded, "/v1/payment-channel-deposits") ||
            route_prefix?(decoded, "/v1/sandbox/invoices") ||
            route_prefix?(decoded, "/v1/sandbox/refunds") ||
            route_prefix?(decoded, "/v1/sandbox/payment-channels") ||
            route_prefix?(decoded, "/v1/sandbox/payment-channel-deposits")
        if meta.role != :payment
          raise SigningError, "Invoices, refunds, and payment-channel routes require a payment key (pk_live_* / pk_test_*)."
        end
      else
        raise SigningError, "Unsupported Paymos Merchant API route for HMAC signing."
      end

      true
    end

    # --- RFC 3986 encode-before-sort query canonicalization ---

    def reject_credential_in_query_component!(value, label)
      return if value.empty?

      if Redactor.redact_secrets(value) != value
        raise SigningError, "#{label} contains disallowed credentials or deeply nested escape evasion."
      end

      variants, exceeded = Redactor.decode_escaped_variants(value)
      raise SigningError, "#{label} contains excessively nested escapes." if exceeded

      variants.each do |variant|
        if Redactor.contains_control_char?(variant)
          raise SigningError, "#{label} must not contain control characters."
        end
        if Redactor.contains_anchored_secret_prefix?(variant)
          raise SigningError, "#{label} must not contain Paymos credential prefixes."
        end
      end
    end

    # Encodes a Hash (values may be String or Array of Strings) or Array of [k, v]
    # pairs per Paymos RFC 3986 encode-before-sort rules.
    def canonical_query(params)
      return "" if params.nil?

      unless params.is_a?(Hash) || params.is_a?(Array)
        raise SigningError, "Query parameters must be a Hash or an Array of 2-element [key, value] pairs."
      end
      return "" if params.empty?

      pairs = []
      entries = if params.is_a?(Hash)
                  params.to_a
                else
                  params.each do |entry|
                    unless entry.is_a?(Array) && entry.length == 2
                      raise SigningError, "Query array entries must be exact 2-element [key, value] tuples."
                    end
                  end
                  params
                end
      entries.each do |k, v_or_list|
        key_str = k.is_a?(Symbol) ? k.to_s : k
        unless key_str.is_a?(String) && !key_str.empty? &&
               !Redactor.contains_lone_surrogate?(key_str) &&
               !Redactor.contains_control_char?(key_str)
          raise SigningError, "Query key must be non-empty valid UTF-8 without control characters."
        end
        reject_credential_in_query_component!(key_str, "query key")

        vals = v_or_list.is_a?(Array) ? v_or_list : [v_or_list]
        raise SigningError, "Query parameter value list must not be empty." if vals.empty?

        ek = rfc3986_escape(key_str)
        vals.each do |v|
          val_str = v.is_a?(String) ? v : v.to_s
          if val_str.empty? || Redactor.contains_lone_surrogate?(val_str) || Redactor.contains_control_char?(val_str)
            raise SigningError, "Query value must be non-empty valid UTF-8 without control characters."
          end
          reject_credential_in_query_component!(val_str, "query value")
          pairs << [ek, rfc3986_escape(val_str)]
        end
      end

      return "" if pairs.empty?

      pairs.sort! do |a, b|
        cmp = a[0] <=> b[0]
        cmp == 0 ? (a[1] <=> b[1]) : cmp
      end

      "?#{pairs.map { |ek, ev| "#{ek}=#{ev}" }.join('&')}"
    end

    def canonicalize_query(raw)
      return "" if raw.nil? || raw.empty?
      return canonical_query(raw) if raw.is_a?(Hash) || raw.is_a?(Array)

      unless raw.is_a?(String)
        raise SigningError, "Query must be a String, Hash, or Array of pairs."
      end
      raise SigningError, "Query string must not be a bare '?'." if raw == "?"
      if !Redactor.printable_ascii_only?(raw) || raw.count(QUERY_FORBIDDEN_CHARS) > 0
        raise SigningError, "Query string must be printable ASCII without whitespace, controls, or disallowed delimiters."
      end

      trimmed = raw.start_with?("?") ? raw.byteslice(1, raw.bytesize - 1) : raw
      raise SigningError, "Query string must not be a bare '?'." if trimmed.empty?
      raise SigningError, "Query string must not contain multiple '?' characters." if trimmed.include?("?")

      pairs = []
      trimmed.split("&", -1).each do |seg|
        eq = seg.index("=")
        if eq.nil? || eq <= 0 || eq == seg.bytesize - 1
          raise SigningError, "Each query parameter must be formatted as non-empty key=value."
        end

        raw_k = seg.byteslice(0, eq)
        raw_v = seg.byteslice(eq + 1, seg.bytesize - eq - 1)
        if raw_v.include?("=")
          raise SigningError, "Query parameter values must percent-encode '=' as '%3D'."
        end

        dec_k, ok_k = percent_decode_once(raw_k)
        if !ok_k || dec_k.empty? || Redactor.contains_control_char?(dec_k)
          raise SigningError, "Query parameter key has invalid percent-encoding or control characters."
        end
        dec_v, ok_v = percent_decode_once(raw_v)
        if !ok_v || dec_v.empty? || Redactor.contains_control_char?(dec_v)
          raise SigningError, "Query parameter value has invalid percent-encoding or control characters."
        end

        reject_credential_in_query_component!(raw_k, "query key")
        reject_credential_in_query_component!(raw_v, "query value")
        pairs << [dec_k, dec_v]
      end

      canonical_query(pairs)
    end

    def build_string_to_sign(timestamp:, method:, path:, query: "", body: "")
      unless timestamp.is_a?(Integer) && timestamp >= 1 && timestamp <= Catalog::MAX_UNIX_TIMESTAMP
        raise SigningError, "Timestamp must be a positive Unix epoch second."
      end
      unless method.is_a?(String) && !method.empty? && method.bytesize <= MAX_HTTP_METHOD_LENGTH &&
             method.match?(/\A[A-Za-z]+\z/)
        raise SigningError, "HTTP method must be a non-empty ASCII alphabetic token."
      end

      clean_path = validate_api_path(path)
      norm_query = canonicalize_query(query)
      body_hash = sha256_body_hash(body)
      "#{timestamp}\n#{method.upcase}\n#{clean_path}\n#{norm_query}\n#{body_hash}"
    end

    def sign_request(api_key:, api_secret:, timestamp:, method:, path:, query: "", body: "")
      meta = validate_credential_pair(api_key, api_secret)
      clean_path = validate_api_path(path)
      validate_key_for_route(meta, clean_path)

      canonical = build_string_to_sign(
        timestamp: timestamp,
        method: method,
        path: clean_path,
        query: query,
        body: body
      )
      ts_str = timestamp.to_s
      body_hash = sha256_body_hash(body)

      raw_hmac = OpenSSL::HMAC.digest("SHA256", api_secret.b, canonical.b)
      sig = [raw_hmac].pack("m0")
      auth = "#{Catalog::AUTHORIZATION_SCHEME_PREFIX}#{api_key}:#{sig}"

      SignedRequest.new(
        timestamp: ts_str,
        body_sha256: body_hash,
        string_to_sign: canonical,
        signature: sig,
        authorization: auth,
        headers: {
          Catalog::AUTHORIZATION_HEADER => auth,
          Catalog::REQUEST_TIMESTAMP_HEADER => ts_str
        }
      )
    end
  end
end
