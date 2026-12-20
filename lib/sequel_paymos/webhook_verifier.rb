# frozen_string_literal: true

require "digest"
require "openssl"

module SequelPaymos
  # Fail-closed Paymos webhook verifier, strict HTTP framing validator, and
  # strict RFC 8259 JSON event envelope constructor.
  #
  # Security guarantees:
  # - Branchless, non-short-circuiting OpenSSL.fixed_length_secure_compare
  #   across ALL (secret_slot, v1) pairs for primary + rotated whsec_* secrets.
  # - Non-prefixed constant-work dummy HMAC key ("paymos-sequel-constant-work-pad0")
  #   when primary or previous secret material is missing/invalid; fails closed
  #   whenever primary secret is nil/empty/invalid (ignoring previous secret)
  #   with uniform 401 / :signature_mismatch and zero secret-presence oracle.
  # - Tolerance window [0, 86400] seconds allowing 0 (exact-second match).
  # - Strict HTTP framing priority:
  #     405 (+ Allow: POST) -> 413 (1 MiB) -> 415 (Content-Encoding) ->
  #     400 (CL+TE / TE / CL / forbidden aliases / multi-header & O(N) comma-joined duplicates) ->
  #     415 (Content-Type) -> 401 (missing/invalid signature) ->
  #     400 (strict RFC 8259 JSON & schema).
  module WebhookVerifier
    DEFAULT_TOLERANCE_SECONDS = 300
    MIN_TOLERANCE_SECONDS = 0
    MAX_TOLERANCE_SECONDS = 86_400
    MAX_HEADER_BYTES = 4096
    MAX_SIGNATURES = 16
    MAX_PAYLOAD_BYTES = 1_048_576 # 1 MiB
    MAX_IDENTIFIER_BYTES = 256
    MAX_VERSION_INT = 2_147_483_647

    # Non-prefixed constant-work dummy HMAC key (ZERO whsec_ prefix!).
    DUMMY_WEBHOOK_HMAC_KEY = "paymos-sequel-constant-work-pad0"

    DISALLOWED_SECRET_PREFIXES = %w[
      pk_live_ pk_test_ pk_
      rk_live_ rk_test_ rk_
      sk_live_ sk_test_ sk_
      rs_live_ rs_test_ rs_
      wgt_live_ wgt_test_ wgt_
    ].freeze

    BARE_WEBHOOK_SECRET_PREFIXES = {
      "whsec_" => true,
      "whsec_live_" => true,
      "whsec_test_" => true
    }.freeze

    # Dynamically constructed set of forbidden non-canonical signature header aliases.
    FORBIDDEN_SIGNATURE_ALIASES = begin
      vendor = "paymos"
      [
        "x-#{vendor}-signature",
        "x-#{vendor}-webhook",
        "x-#{vendor}-webhook-signature",
        "#{vendor}-webhook-signature",
        "#{vendor}-signature",
        "webhook-signature",
        "x-webhook-signatures",
        "webhook-signatures",
        "x-signature",
        "x-hub-signature",
        "x-hub-signature-256"
      ].each_with_object({}) { |name, h| h[name] = true }.freeze
    end

    METHOD_OVERRIDE_HEADERS = {
      "x-http-method-override" => true,
      "x-method-override" => true,
      "x-http-method" => true
    }.freeze

    RFC9110_TCHAR_RE = /\A[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}\z/
    LOWER_HEX_64_RE = /\A[0-9a-f]{64}\z/
    LOWER_HEX_RE = /\A[0-9a-f]+\z/
    FUTURE_VERSION_KEY_RE = /\Av[2-9][0-9]*\z/
    POSITIVE_UNIX_RE = /\A[1-9][0-9]{0,11}\z/
    NONNEG_INT_RE = /\A(?:0|[1-9][0-9]{0,18})\z/
    CANONICAL_CL_RE = /\A(?:0|[1-9][0-9]*)\z/

    ParsedHeader = Struct.new(:timestamp, :timestamp_str, :signatures, :digests, keyword_init: true)
    VerificationResult = Struct.new(
      :valid,
      :reason,
      :message,
      :timestamp,
      :matched_index,
      :matched_secret,
      :signature_count,
      :skew_seconds,
      keyword_init: true
    ) do
      def valid?
        valid == true
      end
    end

    WebhookEvent = Struct.new(
      :event_id,
      :event_type,
      :version,
      :occurred_at,
      :data,
      :verified_timestamp,
      :matched_secret,
      keyword_init: true
    )

    module_function

    def valid_rfc9110_header_name?(name)
      name.is_a?(String) && RFC9110_TCHAR_RE.match?(name)
    end

    def forbidden_header_value_char?(val)
      return true unless val.is_a?(String)

      raw = val.b
      utf8 = raw.dup.force_encoding(Encoding::UTF_8)
      return true unless utf8.valid_encoding?

      utf8.each_codepoint do |cp|
        return true if cp <= 0x08 || (cp >= 0x0A && cp <= 0x1F) ||
                       (cp >= 0x7F && cp <= 0x9F) || cp == 0x2028 || cp == 0x2029
      end
      false
    end

    def forbidden_signature_alias?(name)
      return false unless name.is_a?(String)

      FORBIDDEN_SIGNATURE_ALIASES.key?(name.strip.downcase)
    end

    def valid_webhook_secret?(secret)
      return false unless secret.is_a?(String) && !secret.empty? &&
                          secret.bytesize <= Redactor::MAX_CREDENTIAL_LENGTH &&
                          !Redactor.contains_lone_surrogate?(secret)
      return false if Redactor.contains_whitespace_or_control?(secret) || !Redactor.printable_ascii_only?(secret)

      lower = secret.downcase
      return false if DISALLOWED_SECRET_PREFIXES.any? { |p| lower.start_with?(p) }
      return false if BARE_WEBHOOK_SECRET_PREFIXES.key?(lower)

      secret.start_with?("whsec_") && secret.bytesize > 6
    end

    def compute_payload_sha256(raw_body)
      raw = raw_body.is_a?(String) ? raw_body.b : raw_body.to_s.b
      Digest::SHA256.hexdigest(raw)
    end

    def sign_payload(secret:, timestamp:, raw_body:)
      raise ValidationError, "Webhook signing secret must start with whsec_ and include material." unless valid_webhook_secret?(secret)
      unless timestamp.is_a?(Integer) && timestamp >= 1 && timestamp <= Catalog::MAX_UNIX_TIMESTAMP
        raise ValidationError, "Webhook timestamp must be a positive Unix second."
      end

      raw = raw_body.is_a?(String) ? raw_body.b : raw_body.to_s.b
      OpenSSL::HMAC.hexdigest("SHA256", secret.b, "#{timestamp}.#{raw}")
    end

    def build_signature_header(secret:, timestamp:, raw_body:, secondary_secret: nil)
      primary = sign_payload(secret: secret, timestamp: timestamp, raw_body: raw_body)
      header = "t=#{timestamp},v1=#{primary}"
      if !secondary_secret.nil? && !secondary_secret.empty?
        secondary = sign_payload(secret: secondary_secret, timestamp: timestamp, raw_body: raw_body)
        header = "#{header},v1=#{secondary}"
      end
      header
    end

    # Strictly O(N) scan over comma-separated segments of X-Webhook-Signature
    # detecting > 1 "t=" segments (comma-joined duplicate headers with or without spaces).
    def duplicate_timestamp_in_signature_header?(header)
      return false unless header.is_a?(String)

      raw = header.b
      n = raw.bytesize
      t_count = 0
      start_idx = 0
      while start_idx <= n
        end_idx = raw.index(",", start_idx) || n
        eq = raw.index("=", start_idx)
        if !eq.nil? && eq < end_idx && eq > start_idx
          key = raw.byteslice(start_idx, eq - start_idx).tr(" \t", "")
          if key == "t"
            t_count += 1
            return true if t_count > 1
          end
        end
        break if end_idx == n

        start_idx = end_idx + 1
      end
      false
    end

    # Detects _method query override across '&' and ';' delimiters and up to
    # 6-pass percent-decoding (failing closed on invalid UTF-8, malformed, or
    # >6-pass escapes). Strips optional leading '?'.
    def method_override_query_param?(raw_query)
      return false if raw_query.nil? || raw_query.empty?

      q = raw_query.b
      q = q.byteslice(1, q.bytesize - 1) if q.start_with?("?".b)
      return false if q.empty?

      q.split(/[&;]/n).each do |seg|
        next if seg.empty?

        eq = seg.index("=".b)
        raw_key = eq ? seg.byteslice(0, eq) : seg
        key_utf8 = raw_key.dup.force_encoding(Encoding::UTF_8)
        return true unless key_utf8.valid_encoding?
        return true if key_utf8.casecmp?("_method")

        forms, ok = Signer.decode_percent_fixed_point(key_utf8)
        return true unless ok

        return true if forms.any? { |f| f.casecmp?("_method") }
      end
      false
    end

    # Normalizes headers from a Hash (including Rack HTTP_* env hashes or
    # { name => [v1, v2] }) or an Array of [name, value] pairs into an ordered
    # list of [original_name, [values...]].
    def normalize_headers(headers)
      return [] if headers.nil?

      entries = []
      if headers.is_a?(Hash)
        headers.each do |k, v|
          name = normalize_rack_header_name(k.to_s)
          vals = v.is_a?(Array) ? v.map(&:to_s) : [v.to_s]
          entries << [name, vals]
        end
      elsif headers.is_a?(Array)
        headers.each do |pair|
          next unless pair.is_a?(Array) && pair.length == 2

          name = normalize_rack_header_name(pair[0].to_s)
          val = pair[1]
          vals = val.is_a?(Array) ? val.map(&:to_s) : [val.to_s]
          entries << [name, vals]
        end
      else
        raise WebhookFramingError.new(
          status: 400,
          code: "invalid_header",
          title: "Bad Request",
          detail: "HTTP headers must be a Hash or Array of [name, value] pairs."
        )
      end
      entries
    end

    def normalize_rack_header_name(name)
      if name.start_with?("HTTP_") && name.bytesize > 5 && name == name.upcase
        name.byteslice(5, name.bytesize - 5).tr("_", "-")
      elsif name == "CONTENT_LENGTH"
        "Content-Length"
      elsif name == "CONTENT_TYPE"
        "Content-Type"
      elsif name == "CONTENT_ENCODING"
        "Content-Encoding"
      else
        name
      end
    end

    def validate_content_encoding_values!(values)
      return true if values.empty?

      if values.length > 1
        raise WebhookFramingError.new(
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook Content-Encoding must be absent or single identity token."
        )
      end
      val = values[0]
      if val.empty? || Redactor.contains_lone_surrogate?(val) ||
         Redactor.contains_control_char?(val) || val.include?(",")
        raise WebhookFramingError.new(
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook Content-Encoding must be absent or single identity token."
        )
      end
      trimmed = val.gsub(/\A[ \t]+|[ \t]+\z/, "")
      unless !trimmed.empty? && trimmed.casecmp?("identity")
        raise WebhookFramingError.new(
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook Content-Encoding must be absent or single identity token."
        )
      end
      true
    end

    def validate_content_type_values!(values)
      if values.length != 1
        raise WebhookFramingError.new(
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook Content-Type must be a single application/json header."
        )
      end

      val = values[0]
      if val.empty? || Redactor.contains_lone_surrogate?(val) ||
         Redactor.contains_control_char?(val) || val.include?(",")
        raise WebhookFramingError.new(
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook Content-Type must be application/json (optional charset=utf-8)."
        )
      end

      parts = val.split(";", -1)
      media_type = parts[0].gsub(/\A[ \t]+|[ \t]+\z/, "")
      unless media_type.casecmp?("application/json")
        raise WebhookFramingError.new(
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook Content-Type must be application/json (optional charset=utf-8)."
        )
      end

      seen_charset = false
      parts[1..].each do |param|
        trimmed = param.gsub(/\A[ \t]+|[ \t]+\z/, "")
        if trimmed.empty?
          raise WebhookFramingError.new(
            status: 415,
            code: "unsupported_media_type",
            title: "Unsupported Media Type",
            detail: "Webhook Content-Type contains an empty parameter."
          )
        end
        eq = trimmed.index("=")
        if eq.nil? || eq == 0 || eq == trimmed.bytesize - 1
          raise WebhookFramingError.new(
            status: 415,
            code: "unsupported_media_type",
            title: "Unsupported Media Type",
            detail: "Webhook Content-Type contains an invalid parameter."
          )
        end
        p_name = trimmed.byteslice(0, eq).gsub(/\A[ \t]+|[ \t]+\z/, "")
        p_val = trimmed.byteslice(eq + 1, trimmed.bytesize - eq - 1).gsub(/\A[ \t]+|[ \t]+\z/, "")
        if p_val.bytesize >= 2 && p_val.start_with?('"') && p_val.end_with?('"')
          p_val = p_val.byteslice(1, p_val.bytesize - 2)
        end
        if seen_charset || !p_name.casecmp?("charset") || !p_val.casecmp?("utf-8")
          raise WebhookFramingError.new(
            status: 415,
            code: "unsupported_media_type",
            title: "Unsupported Media Type",
            detail: "Webhook Content-Type charset must be utf-8."
          )
        end
        seen_charset = true
      end
      true
    end

    # Validates strict HTTP webhook framing in canonical order:
    #   1. 405 + Allow: POST (non-POST, _method query param, method-override headers)
    #   2. 413 1 MiB body cap
    #   3. 415 single "identity" Content-Encoding
    #   4. 400 RFC 9110 header syntax, CL+TE, TE, CL, forbidden aliases, duplicate signature headers
    #   5. 415 single application/json (optional charset=utf-8) Content-Type
    #   6. 401 missing X-Webhook-Signature
    def validate_http_request(method:, headers:, raw_body:, query_string: "", max_payload_bytes: MAX_PAYLOAD_BYTES)
      unless max_payload_bytes.is_a?(Integer) && max_payload_bytes >= 1 && max_payload_bytes <= MAX_PAYLOAD_BYTES
        raise ConfigurationError, "max_payload_bytes must be an integer between 1 and #{MAX_PAYLOAD_BYTES}."
      end
      cap = max_payload_bytes

      # 1. 405 + Allow: POST
      if method.to_s != "POST"
        raise WebhookFramingError.new(
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "Webhook endpoint requires HTTP POST.",
          extra_headers: { "Allow" => "POST" }
        )
      end

      if method_override_query_param?(query_string.to_s)
        raise WebhookFramingError.new(
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "HTTP method override query parameter is not permitted.",
          extra_headers: { "Allow" => "POST" }
        )
      end

      entries = normalize_headers(headers)

      entries.each do |name, _vals|
        if METHOD_OVERRIDE_HEADERS.key?(name.downcase)
          raise WebhookFramingError.new(
            status: 405,
            code: "method_not_allowed",
            title: "Method Not Allowed",
            detail: "HTTP method override headers are not permitted.",
            extra_headers: { "Allow" => "POST" }
          )
        end
      end

      te_vals = []
      cl_vals = []
      ce_vals = []
      ct_vals = []
      sig_vals = []
      has_alias = false

      entries.each do |name, vals|
        lower = name.downcase
        has_alias = true if FORBIDDEN_SIGNATURE_ALIASES.key?(lower)
        case lower
        when "transfer-encoding" then te_vals.concat(vals)
        when "content-length" then cl_vals.concat(vals)
        when "content-encoding" then ce_vals.concat(vals)
        when "content-type" then ct_vals.concat(vals)
        when "x-webhook-signature" then sig_vals.concat(vals)
        end
      end

      body_bytes = raw_body.nil? ? "".b : raw_body.to_s.b

      # 2. 413 1 MiB body cap BEFORE 415 Content-Encoding
      if body_bytes.bytesize > cap
        raise WebhookFramingError.new(
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: "Webhook payload exceeds maximum allowed size (1 MiB)."
        )
      end
      if te_vals.empty? && cl_vals.length == 1 && CANONICAL_CL_RE.match?(cl_vals[0]) &&
         (cl_vals[0].bytesize > 18 || cl_vals[0].to_i > cap)
        raise WebhookFramingError.new(
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: "Webhook payload exceeds maximum allowed size (1 MiB)."
        )
      end

      # 3. 415 single "identity" Content-Encoding
      validate_content_encoding_values!(ce_vals)

      # 4. 400 RFC 9110 header syntax, CL+TE, TE, CL, forbidden aliases, duplicate signatures
      entries.each do |name, vals|
        unless valid_rfc9110_header_name?(name)
          raise WebhookFramingError.new(
            status: 400,
            code: "invalid_header",
            title: "Bad Request",
            detail: "HTTP header name violates RFC 9110 syntax."
          )
        end
        vals.each do |v|
          if forbidden_header_value_char?(v)
            raise WebhookFramingError.new(
              status: 400,
              code: "invalid_header",
              title: "Bad Request",
              detail: "HTTP header value contains disallowed control characters."
            )
          end
        end
      end

      if !te_vals.empty? && !cl_vals.empty?
        raise WebhookFramingError.new(
          status: 400,
          code: "invalid_framing",
          title: "Bad Request",
          detail: "Conflicting Content-Length and Transfer-Encoding headers are not permitted."
        )
      end

      unless te_vals.empty?
        if te_vals.length > 1
          raise WebhookFramingError.new(
            status: 400,
            code: "invalid_framing",
            title: "Bad Request",
            detail: "Duplicate Transfer-Encoding headers are not permitted."
          )
        end
        te_val = te_vals[0].gsub(/\A[ \t]+|[ \t]+\z/, "")
        if te_val.empty? || te_val.include?(",") || !te_val.casecmp?("chunked")
          raise WebhookFramingError.new(
            status: 400,
            code: "invalid_framing",
            title: "Bad Request",
            detail: "Unsupported Transfer-Encoding value."
          )
        end
      end

      unless cl_vals.empty?
        if cl_vals.length > 1
          raise WebhookFramingError.new(
            status: 400,
            code: "invalid_framing",
            title: "Bad Request",
            detail: "Duplicate Content-Length headers are not permitted."
          )
        end
        cl_raw = cl_vals[0]
        if cl_raw.include?(",") || !NONNEG_INT_RE.match?(cl_raw)
          raise WebhookFramingError.new(
            status: 400,
            code: "invalid_framing",
            title: "Bad Request",
            detail: "Content-Length must be a canonical non-negative integer."
          )
        end
        declared_cl = cl_raw.to_i
        if declared_cl != body_bytes.bytesize
          raise WebhookFramingError.new(
            status: 400,
            code: "invalid_framing",
            title: "Bad Request",
            detail: "Webhook body length does not match declared Content-Length."
          )
        end
      end

      if has_alias
        raise WebhookFramingError.new(
          status: 400,
          code: "forbidden_header_alias",
          title: "Bad Request",
          detail: "Non-canonical webhook signature header alias is not permitted."
        )
      end

      if sig_vals.length > 1 || (sig_vals.length == 1 && duplicate_timestamp_in_signature_header?(sig_vals[0]))
        raise WebhookFramingError.new(
          status: 400,
          code: "duplicate_signature_header",
          title: "Bad Request",
          detail: "Duplicate X-Webhook-Signature header is not permitted."
        )
      end

      # 5. 415 single application/json (optional charset=utf-8) Content-Type
      validate_content_type_values!(ct_vals)

      # 6. 401 missing X-Webhook-Signature
      if sig_vals.empty?
        raise WebhookFramingError.new(
          status: 401,
          code: "invalid_signature",
          title: "Unauthorized",
          detail: "Webhook signature verification failed."
        )
      end

      [body_bytes, sig_vals[0]]
    end

    # Strictly parses X-Webhook-Signature in a single O(N) pass:
    #   t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]
    def parse_signature_header(header)
      unless header.is_a?(String) && !header.empty? && header.bytesize <= MAX_HEADER_BYTES
        raise ValidationError, "Signature header is empty or exceeds #{MAX_HEADER_BYTES} bytes."
      end
      unless Redactor.printable_ascii_only?(header)
        raise ValidationError, "Signature header contains whitespace, control, or non-ASCII bytes."
      end

      raw = header.b
      n = raw.bytesize
      has_timestamp = false
      timestamp = 0
      timestamp_str = nil
      sigs = []
      digests = []
      seg_count = 0

      start_idx = 0
      while start_idx <= n
        end_idx = raw.index(",", start_idx) || n
        seg_count += 1
        raise ValidationError, "Signature header contains too many segments." if seg_count > 64

        part = raw.byteslice(start_idx, end_idx - start_idx)
        raise ValidationError, "Signature header contains empty segment." if part.empty?

        eq = part.index("=")
        if eq.nil? || eq <= 0 || eq == part.bytesize - 1
          raise ValidationError, "Signature header segment must be key=value."
        end

        key = part.byteslice(0, eq)
        val = part.byteslice(eq + 1, part.bytesize - eq - 1)
        raise ValidationError, "Signature header value must not contain '='." if val.include?("=")

        case key
        when "t"
          raise ValidationError, "Signature header must contain exactly one t= field." if has_timestamp
          unless POSITIVE_UNIX_RE.match?(val)
            raise ValidationError, "Signature timestamp must be a positive Unix integer without leading zeros."
          end

          ts_val = val.to_i
          if ts_val < 1 || ts_val > Catalog::MAX_UNIX_TIMESTAMP
            raise ValidationError, "Signature timestamp is out of bounds."
          end
          has_timestamp = true
          timestamp = ts_val
          timestamp_str = val
        when "v1"
          raise ValidationError, "Signature header exceeds maximum #{MAX_SIGNATURES} v1 signatures." if sigs.length >= MAX_SIGNATURES
          unless LOWER_HEX_64_RE.match?(val)
            raise ValidationError, "v1 signature must be 64 lowercase hex characters."
          end

          digest = [val].pack("H*")
          raise ValidationError, "v1 signature hex decoding failed." unless digest.bytesize == 32

          sigs << val
          digests << digest
        else
          unless FUTURE_VERSION_KEY_RE.match?(key) && val.bytesize >= 2 && val.bytesize.even? && LOWER_HEX_RE.match?(val)
            raise ValidationError, "Signature header contains unsupported field."
          end
        end

        break if end_idx == n

        start_idx = end_idx + 1
        raise ValidationError, "Signature header contains trailing comma." if start_idx == n
      end

      if !has_timestamp || digests.empty?
        raise ValidationError, "Signature header must include t= and at least one v1=."
      end

      ParsedHeader.new(
        timestamp: timestamp,
        timestamp_str: timestamp_str,
        signatures: sigs.freeze,
        digests: digests.freeze
      ).freeze
    end

    # Branchless non-short-circuiting comparison across EVERY candidate digest
    # using OpenSSL.fixed_length_secure_compare.
    def match_all_digests_branchless(digests, expected_digest)
      matched = 0
      first_idx = -1
      digests.each_with_index do |candidate, idx|
        eq = OpenSSL.fixed_length_secure_compare(expected_digest, candidate) ? 1 : 0
        take = eq & (1 ^ matched)
        mask = -take
        first_idx = (idx & mask) | (first_idx & ~mask)
        matched |= eq
      end
      [matched, first_idx]
    end

    # Verifies X-Webhook-Signature fail-closed in branchless constant time across
    # ALL (secret, v1) pairs with zero secret-presence oracle.
    def verify_signature_detailed(raw_body:, header:, secret:, previous_secret: nil,
                                  max_age_seconds: DEFAULT_TOLERANCE_SECONDS,
                                  max_future_skew_seconds: DEFAULT_TOLERANCE_SECONDS,
                                  max_payload_bytes: MAX_PAYLOAD_BYTES,
                                  now_unix: nil)
      if !max_payload_bytes.is_a?(Integer) || max_payload_bytes < 1 || max_payload_bytes > MAX_PAYLOAD_BYTES
        return VerificationResult.new(
          valid: false,
          reason: :invalid_max_payload,
          message: "max_payload_bytes must be between 1 and #{MAX_PAYLOAD_BYTES}.",
          matched_index: -1,
          signature_count: 0,
          skew_seconds: 0
        )
      end

      body_bytes = raw_body.nil? ? "".b : raw_body.to_s.b
      if body_bytes.bytesize > max_payload_bytes
        return VerificationResult.new(
          valid: false,
          reason: :payload_too_large,
          message: "Webhook payload exceeds maximum allowed size (1 MiB).",
          matched_index: -1,
          signature_count: 0,
          skew_seconds: 0
        )
      end

      if !max_age_seconds.is_a?(Integer) || max_age_seconds < MIN_TOLERANCE_SECONDS ||
         max_age_seconds > MAX_TOLERANCE_SECONDS
        return VerificationResult.new(
          valid: false,
          reason: :invalid_tolerance,
          message: "max_age_seconds must be between 0 and #{MAX_TOLERANCE_SECONDS}.",
          matched_index: -1,
          signature_count: 0,
          skew_seconds: 0
        )
      end

      if !max_future_skew_seconds.is_a?(Integer) || max_future_skew_seconds < MIN_TOLERANCE_SECONDS ||
         max_future_skew_seconds > MAX_TOLERANCE_SECONDS
        return VerificationResult.new(
          valid: false,
          reason: :invalid_tolerance,
          message: "max_future_skew_seconds must be between 0 and #{MAX_TOLERANCE_SECONDS}.",
          matched_index: -1,
          signature_count: 0,
          skew_seconds: 0
        )
      end

      ref_now = now_unix.nil? ? Time.now.to_i : now_unix
      if !ref_now.is_a?(Integer) || ref_now < 1 || ref_now > Catalog::MAX_UNIX_TIMESTAMP
        return VerificationResult.new(
          valid: false,
          reason: :invalid_clock,
          message: "Reference Unix timestamp must be positive.",
          matched_index: -1,
          signature_count: 0,
          skew_seconds: 0
        )
      end

      # Validate header syntax and timestamp window BEFORE touching secrets.
      if header.nil? || !header.is_a?(String) || header.empty?
        return VerificationResult.new(
          valid: false,
          reason: :missing_signature,
          message: "Missing X-Webhook-Signature header.",
          matched_index: -1,
          signature_count: 0,
          skew_seconds: 0
        )
      end

      begin
        parsed = parse_signature_header(header)
      rescue ValidationError
        return VerificationResult.new(
          valid: false,
          reason: :malformed_header,
          message: "Malformed X-Webhook-Signature header.",
          matched_index: -1,
          signature_count: 0,
          skew_seconds: 0
        )
      end

      age = ref_now - parsed.timestamp
      skew = age.abs
      if age > max_age_seconds
        return VerificationResult.new(
          valid: false,
          reason: :timestamp_expired,
          message: "Webhook timestamp is older than max_age_seconds.",
          timestamp: parsed.timestamp,
          matched_index: -1,
          signature_count: parsed.digests.length,
          skew_seconds: skew
        )
      end
      if -age > max_future_skew_seconds
        return VerificationResult.new(
          valid: false,
          reason: :timestamp_in_future,
          message: "Webhook timestamp exceeds max_future_skew_seconds.",
          timestamp: parsed.timestamp,
          matched_index: -1,
          signature_count: parsed.digests.length,
          skew_seconds: skew
        )
      end

      # Fail closed whenever primary secret is nil/empty/invalid (EVEN IF previous_secret
      # is configured and valid), or whenever a non-empty previous_secret is invalid
      # (including non-String values like Integer 12345).
      primary_valid = valid_webhook_secret?(secret)
      has_prev = !previous_secret.nil? && previous_secret != ""
      prev_valid = !has_prev || valid_webhook_secret?(previous_secret)
      config_valid = primary_valid && prev_valid

      signed_payload = "#{parsed.timestamp_str}.#{body_bytes}".b

      first_key = config_valid ? secret.b : DUMMY_WEBHOOK_HMAC_KEY.b
      primary_expected = OpenSSL::HMAC.digest("SHA256", first_key, signed_payload)
      primary_matched_bit, primary_idx = match_all_digests_branchless(parsed.digests, primary_expected)

      use_prev = config_valid && has_prev
      second_key = use_prev ? previous_secret.b : DUMMY_WEBHOOK_HMAC_KEY.b
      prev_expected = OpenSSL::HMAC.digest("SHA256", second_key, signed_payload)
      prev_matched_bit, prev_idx = match_all_digests_branchless(parsed.digests, prev_expected)

      cfg_mask = config_valid ? 1 : 0
      prev_mask = use_prev ? 1 : 0
      primary_matched_bit &= cfg_mask
      prev_matched_bit &= prev_mask

      if primary_matched_bit == 1
        return VerificationResult.new(
          valid: true,
          reason: nil,
          message: nil,
          timestamp: parsed.timestamp,
          matched_index: primary_idx,
          matched_secret: :primary,
          signature_count: parsed.digests.length,
          skew_seconds: skew
        )
      end

      if prev_matched_bit == 1
        return VerificationResult.new(
          valid: true,
          reason: nil,
          message: nil,
          timestamp: parsed.timestamp,
          matched_index: prev_idx,
          matched_secret: :previous,
          signature_count: parsed.digests.length,
          skew_seconds: skew
        )
      end

      VerificationResult.new(
        valid: false,
        reason: :signature_mismatch,
        message: "Webhook signature verification failed.",
        timestamp: parsed.timestamp,
        matched_index: -1,
        matched_secret: nil,
        signature_count: parsed.digests.length,
        skew_seconds: skew
      )
    end

    def verify_signature(raw_body:, header:, secret:, previous_secret: nil,
                         max_age_seconds: DEFAULT_TOLERANCE_SECONDS,
                         max_future_skew_seconds: DEFAULT_TOLERANCE_SECONDS,
                         now_unix: nil)
      verify_signature_detailed(
        raw_body: raw_body,
        header: header,
        secret: secret,
        previous_secret: previous_secret,
        max_age_seconds: max_age_seconds,
        max_future_skew_seconds: max_future_skew_seconds,
        now_unix: now_unix
      ).valid?
    end

    # Validates event_id / event_type: non-empty, <= 256 bytes, valid UTF-8,
    # free of whitespace, C0/DEL/C1 controls, U+2028/U+2029, and Unicode Cf
    # format characters (Bidi overrides, ZWSP, etc.).
    def valid_webhook_identifier?(str)
      return false unless str.is_a?(String) && !str.empty? && str.bytesize <= MAX_IDENTIFIER_BYTES

      utf8 = str.b.force_encoding(Encoding::UTF_8)
      return false unless utf8.valid_encoding?
      return false if Redactor.contains_control_char?(utf8)
      return false if utf8.match?(/[\p{Space}\p{Cf}]/)

      true
    end

    def unwrap_json_tokens(value)
      case value
      when StrictJSON::NumberToken
        value.to_value
      when Hash
        out = {}
        value.each { |k, v| out[k] = unwrap_json_tokens(v) }
        out
      when Array
        value.map { |item| unwrap_json_tokens(item) }
      else
        value
      end
    end

    def strict_positive_integer(token, max_value:)
      return nil unless token.is_a?(StrictJSON::NumberToken)
      return nil unless token.integer? && !token.raw.start_with?("-")

      val = token.raw.to_i
      return nil if val < 1 || val > max_value

      val
    end

    # Strictly parses a verified raw UTF-8 Paymos webhook JSON envelope using
    # the hand-written RFC 8259 parser, preserving JSON null in `data`.
    def parse_webhook_event(raw_body, require_known_event_type: false)
      begin
        obj = StrictJSON.parse_object(
          raw_body,
          max_depth: StrictJSON::DEFAULT_MAX_DEPTH,
          max_number_len: StrictJSON::DEFAULT_MAX_NUMBER_LEN,
          preserve_number_tokens: true
        )
      rescue StrictJSON::ParseError => e
        raise WebhookPayloadError.new(reason: e.reason, message: e.message)
      end

      event_id = obj["event_id"]
      unless valid_webhook_identifier?(event_id)
        raise WebhookPayloadError.new(
          reason: :invalid_payload,
          message: "Webhook event_id must be a valid non-empty identifier without whitespace or controls."
        )
      end

      event_type = obj["event_type"]
      unless valid_webhook_identifier?(event_type) && Redactor.printable_ascii_only?(event_type)
        raise WebhookPayloadError.new(
          reason: :invalid_payload,
          message: "Webhook event_type must be a valid non-empty ASCII identifier without whitespace or controls."
        )
      end
      if require_known_event_type && !Catalog.webhook_event_type?(event_type)
        raise WebhookPayloadError.new(
          reason: :unknown_event_type,
          message: "Webhook event_type is not a recognized Paymos event."
        )
      end

      version = strict_positive_integer(obj["version"], max_value: MAX_VERSION_INT)
      if version.nil?
        raise WebhookPayloadError.new(
          reason: :invalid_payload,
          message: "Webhook version must be a positive integer."
        )
      end

      occurred_at = strict_positive_integer(obj["occurred_at"], max_value: Catalog::MAX_UNIX_TIMESTAMP)
      if occurred_at.nil?
        raise WebhookPayloadError.new(
          reason: :invalid_payload,
          message: "Webhook occurred_at must be a positive Unix timestamp within valid bounds."
        )
      end

      data_obj = obj["data"]
      unless data_obj.is_a?(Hash)
        raise WebhookPayloadError.new(
          reason: :invalid_payload,
          message: "Webhook data must be a JSON object."
        )
      end

      WebhookEvent.new(
        event_id: event_id,
        event_type: event_type,
        version: version,
        occurred_at: occurred_at,
        data: unwrap_json_tokens(data_obj),
        verified_timestamp: nil,
        matched_secret: nil
      )
    end

    def construct_event(raw_body:, header:, secret:, previous_secret: nil,
                        max_age_seconds: DEFAULT_TOLERANCE_SECONDS,
                        max_future_skew_seconds: DEFAULT_TOLERANCE_SECONDS,
                        max_payload_bytes: MAX_PAYLOAD_BYTES,
                        now_unix: nil,
                        require_known_event_type: false)
      res = verify_signature_detailed(
        raw_body: raw_body,
        header: header,
        secret: secret,
        previous_secret: previous_secret,
        max_age_seconds: max_age_seconds,
        max_future_skew_seconds: max_future_skew_seconds,
        max_payload_bytes: max_payload_bytes,
        now_unix: now_unix
      )
      unless res.valid?
        raise WebhookVerificationError.new(
          reason: res.reason,
          message: res.message,
          timestamp: res.timestamp,
          skew_seconds: res.skew_seconds
        )
      end

      ev = parse_webhook_event(raw_body, require_known_event_type: require_known_event_type)
      ev.verified_timestamp = res.timestamp
      ev.matched_secret = res.matched_secret
      ev
    end

    def verify_http_and_construct(method: "POST", headers:, raw_body:, secret:, previous_secret: nil,
                                  query_string: "",
                                  max_age_seconds: DEFAULT_TOLERANCE_SECONDS,
                                  max_future_skew_seconds: DEFAULT_TOLERANCE_SECONDS,
                                  max_payload_bytes: MAX_PAYLOAD_BYTES,
                                  now_unix: nil,
                                  require_known_event_type: false)
      body_bytes, sig_header = validate_http_request(
        method: method,
        headers: headers,
        raw_body: raw_body,
        query_string: query_string,
        max_payload_bytes: max_payload_bytes
      )
      construct_event(
        raw_body: body_bytes,
        header: sig_header,
        secret: secret,
        previous_secret: previous_secret,
        max_age_seconds: max_age_seconds,
        max_future_skew_seconds: max_future_skew_seconds,
        max_payload_bytes: max_payload_bytes,
        now_unix: now_unix,
        require_known_event_type: require_known_event_type
      )
    end
  end
end
