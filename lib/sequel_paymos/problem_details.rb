# frozen_string_literal: true

require "json"
require "uri"

module SequelPaymos
  # Strict RFC 9457 Problem Details envelope with mandatory security headers,
  # strict type URI allowlisting ("about:blank" or validated https:// URI),
  # bounded RFC 8259 JSON parsing, and fail-closed secret redaction.
  class ProblemDetails
    MEDIA_TYPE = "application/problem+json; charset=utf-8"
    ERROR_DOCS_BASE_URL = Catalog::DOCS_ERROR_CODES_URL
    DEFAULT_CODE = "internal_error"
    MAX_FIELD_ERRORS = 64
    MAX_CODE_LEN = 64
    MAX_PARSE_BYTES = 65_536

    CODE_RE = /\A[a-z0-9_.-]{1,64}\z/
    HTTPS_FORBIDDEN_CHARS = '\\@"<>`{}|^\''

    STATUS_TITLES = {
      400 => "Bad Request",
      401 => "Unauthorized",
      403 => "Forbidden",
      404 => "Not Found",
      405 => "Method Not Allowed",
      409 => "Conflict",
      410 => "Gone",
      413 => "Payload Too Large",
      415 => "Unsupported Media Type",
      422 => "Unprocessable Entity",
      429 => "Too Many Requests",
      500 => "Internal Server Error",
      502 => "Bad Gateway",
      503 => "Service Unavailable",
      504 => "Gateway Timeout"
    }.freeze

    FieldError = Struct.new(:code, :field, :message, keyword_init: true) do
      def to_h
        h = { "code" => code }
        h["field"] = field unless field.nil? || field.empty?
        h["message"] = message
        h
      end
    end

    attr_reader :type, :title, :status, :detail, :code, :field, :errors

    def self.valid_code?(code)
      code.is_a?(String) && CODE_RE.match?(code)
    end

    def self.sanitize_code(code)
      valid_code?(code) ? code : DEFAULT_CODE
    end

    def self.type_url_for(code)
      "#{ERROR_DOCS_BASE_URL}##{sanitize_code(code)}"
    end

    def self.valid_https_type_uri?(raw, extra_secrets = [])
      return false unless raw.is_a?(String) && !raw.empty? && raw.bytesize <= Catalog::MAX_URL_LENGTH
      return false unless raw.start_with?("https://")
      return false if !Redactor.printable_ascii_only?(raw) || Redactor.contains_control_char?(raw)
      return false if raw.count(HTTPS_FORBIDDEN_CHARS) > 0
      return false if Redactor.contains_anchored_secret_prefix?(raw)
      return false if Redactor.redact_secrets(raw, *extra_secrets) != raw

      parsed = URI.parse(raw)
      parsed.scheme == "https" &&
        parsed.userinfo.nil? &&
        !parsed.host.nil? && !parsed.host.empty? &&
        parsed.port.is_a?(Integer) && parsed.port >= 1 && parsed.port <= 65_535
    rescue URI::InvalidURIError
      false
    end

    def self.sanitize_type(raw_type, safe_code, extra_secrets = [])
      return "about:blank" if raw_type == "about:blank"
      return raw_type if valid_https_type_uri?(raw_type, extra_secrets)

      type_url_for(safe_code)
    end

    # Strictly parses a bounded RFC 9457 Problem Details JSON body using the
    # hand-written RFC 8259 parser (rejecting duplicate keys, depth > 32,
    # numeric exponent DoS, lone surrogates, BOM, and oversized inputs).
    def self.parse_json(raw_json, max_bytes: MAX_PARSE_BYTES, extra_secrets: [])
      unless raw_json.is_a?(String) && !raw_json.empty? && raw_json.bytesize <= max_bytes
        raise ValidationError, "Problem Details JSON must be a non-empty string within #{max_bytes} bytes."
      end

      begin
        obj = StrictJSON.parse_object(raw_json)
      rescue StrictJSON::ParseError => e
        raise ValidationError, e.message
      end

      raw_errors = obj["errors"]
      parsed_errors = []
      if raw_errors.is_a?(Array)
        raw_errors.first(MAX_FIELD_ERRORS).each do |item|
          next unless item.is_a?(Hash)

          parsed_errors << {
            code: item["code"].is_a?(String) ? item["code"] : DEFAULT_CODE,
            field: item["field"].is_a?(String) ? item["field"] : "",
            message: item["message"].is_a?(String) ? item["message"] : ""
          }
        end
      end

      raw_status = obj["status"]
      status_int = raw_status.is_a?(Integer) ? raw_status : 500

      new(
        status: status_int,
        code: obj["code"].is_a?(String) ? obj["code"] : DEFAULT_CODE,
        title: obj["title"].is_a?(String) ? obj["title"] : "",
        detail: obj["detail"].is_a?(String) ? obj["detail"] : "",
        type: obj["type"].is_a?(String) ? obj["type"] : nil,
        field: obj["field"].is_a?(String) ? obj["field"] : nil,
        errors: parsed_errors,
        extra_secrets: extra_secrets
      )
    end

    def initialize(status:, code: DEFAULT_CODE, title: "", detail: "", type: nil, field: nil,
                   errors: [], extra_secrets: [])
      @status = (status.is_a?(Integer) && status >= 400 && status <= 599) ? status : 500
      @code = self.class.sanitize_code(code.to_s)
      @type = self.class.sanitize_type(type, @code, extra_secrets)

      clean_title = Redactor.sanitize_for_display(title.to_s, *extra_secrets)
      @title = clean_title.empty? ? STATUS_TITLES.fetch(@status, "Error") : clean_title
      @detail = Redactor.sanitize_for_display(detail.to_s, *extra_secrets)
      clean_field = field.nil? ? "" : Redactor.sanitize_for_display(field.to_s, *extra_secrets)
      @field = clean_field.empty? ? nil : clean_field

      sanitized_errors = []
      if errors.is_a?(Array)
        errors.first(MAX_FIELD_ERRORS).each do |item|
          if item.is_a?(FieldError)
            fe_code = item.code
            fe_field = item.field
            fe_msg = item.message
          elsif item.is_a?(Hash)
            fe_code = item[:code] || item["code"]
            fe_field = item[:field] || item["field"]
            fe_msg = item[:message] || item["message"]
          else
            next
          end
          sanitized_errors << FieldError.new(
            code: self.class.sanitize_code(fe_code.to_s),
            field: Redactor.sanitize_for_display(fe_field.to_s, *extra_secrets),
            message: Redactor.sanitize_for_display(fe_msg.to_s, *extra_secrets)
          ).freeze
        end
      end
      @errors = sanitized_errors.freeze
      freeze
    end

    def to_h
      out = {
        "type" => @type,
        "title" => @title,
        "status" => @status,
        "detail" => @detail,
        "code" => @code
      }
      out["field"] = @field unless @field.nil?
      out["errors"] = @errors.map(&:to_h) unless @errors.empty?
      out
    end

    def to_json(*_args)
      JSON.generate(to_h)
    end

    RESERVED_SECURITY_HEADERS = {
      "content-type" => true,
      "x-content-type-options" => true,
      "cache-control" => true
    }.freeze

    def headers(extra_headers = {}, extra_secrets: [])
      hdr = {}
      seen_lower = {}
      if extra_headers.is_a?(Hash)
        extra_headers.each do |k, v|
          name = k.to_s
          val = v.to_s
          next unless WebhookVerifier.valid_rfc9110_header_name?(name)
          next if WebhookVerifier.forbidden_header_value_char?(val)

          lower = name.downcase
          next if RESERVED_SECURITY_HEADERS.key?(lower)
          next if seen_lower.key?(lower)

          seen_lower[lower] = true
          hdr[name] = Redactor.sanitize_for_display(val, *extra_secrets)
        end
      end
      hdr["Content-Type"] = MEDIA_TYPE
      hdr["X-Content-Type-Options"] = "nosniff"
      hdr["Cache-Control"] = "no-store"
      hdr
    end

    def to_rack_response(extra_headers = {}, extra_secrets: [])
      [@status, headers(extra_headers, extra_secrets: extra_secrets), ["#{to_json}\n"]]
    end

    def inspect
      "#<#{self.class.name} status=#{@status} code=#{@code.inspect} type=#{@type.inspect} " \
        "title=#{@title.inspect} detail=#{@detail.inspect}>"
    end

    alias to_s inspect
  end
end
