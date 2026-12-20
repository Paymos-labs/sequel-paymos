# frozen_string_literal: true

module SequelPaymos
  # Base exception class for sequel-paymos. All exception #inspect and #to_s
  # representations sanitize output through Redactor.sanitize_for_display so
  # credentials and control characters never leak into logs or error trackers.
  class Error < StandardError
    def inspect
      safe = defined?(Redactor) ? Redactor.sanitize_for_display(message.to_s) : message.to_s
      "#<#{self.class.name}: #{safe}>"
    end
  end

  class ConfigurationError < Error; end
  class ValidationError < Error; end
  class SigningError < Error; end

  # Raised when an invoice or payment channel deposit attempts a non-monotonic
  # state regression (for example, moving out of a terminal invoice status or
  # regressing a confirmed payment channel deposit to confirming/reorged).
  class InvalidStateTransitionError < Error
    attr_reader :from_status, :to_status

    def initialize(message, from_status: nil, to_status: nil)
      @from_status = from_status
      @to_status = to_status
      super(message)
    end
  end

  # Raised when code attempts to mutate an immutable persisted column such as
  # is_test (sandbox/live isolation) or financial/payment fields once terminal.
  class ImmutableAttributeError < Error
    attr_reader :columns

    def initialize(message, columns: [])
      @columns = Array(columns).map(&:to_sym).freeze
      super(message)
    end
  end

  # Raised when a webhook processing lease is lost before completion.
  class LeaseLostError < Error
    attr_reader :event_id

    def initialize(message, event_id: nil)
      @event_id = event_id
      super(message)
    end
  end

  # Raised on HTTP-layer webhook framing violations (405, 413, 415, 400, 401).
  class WebhookFramingError < Error
    attr_reader :status, :code, :title, :detail, :extra_headers

    def initialize(status:, code:, title:, detail:, extra_headers: {})
      @status = status
      @code = code
      @title = title
      @detail = detail
      @extra_headers = extra_headers.dup.freeze
      super(detail)
    end

    def to_problem_details
      ProblemDetails.new(
        status: @status,
        code: @code,
        title: @title,
        detail: @detail
      )
    end
  end

  # Raised when X-Webhook-Signature verification fails closed.
  class WebhookVerificationError < Error
    attr_reader :reason, :timestamp, :skew_seconds

    def initialize(reason:, message:, timestamp: nil, skew_seconds: 0)
      @reason = reason
      @timestamp = timestamp
      @skew_seconds = skew_seconds
      super(message)
    end

    def status
      case @reason
      when :payload_too_large then 413
      when :forbidden_header_alias, :duplicate_signature_header, :invalid_header then 400
      else 401
      end
    end

    def to_problem_details
      case status
      when 413
        ProblemDetails.new(
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: "Webhook payload exceeds maximum allowed size (1 MiB)."
        )
      when 400
        ProblemDetails.new(
          status: 400,
          code: @reason.to_s,
          title: "Bad Request",
          detail: "Webhook request headers are invalid."
        )
      else
        ProblemDetails.new(
          status: 401,
          code: "invalid_signature",
          title: "Unauthorized",
          detail: "Webhook signature verification failed."
        )
      end
    end
  end

  # Raised when a verified webhook body violates strict RFC 8259 JSON or schema bounds.
  class WebhookPayloadError < Error
    attr_reader :reason

    def initialize(reason:, message:)
      @reason = reason
      super(message)
    end

    def status
      400
    end

    def to_problem_details
      ProblemDetails.new(
        status: 400,
        code: "invalid_payload",
        title: "Bad Request",
        detail: "Webhook payload is invalid."
      )
    end
  end
end
