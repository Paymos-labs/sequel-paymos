# frozen_string_literal: true

require "securerandom"
require "sequel"
require "time"

module SequelPaymos
  # Transactional Sequel-backed webhook deduplication and processing store.
  #
  # Guarantees:
  # - Atomic claim-before-dispatch using SQL primary-key uniqueness on event_id
  #   inside a nested savepoint so unique constraint collisions never abort an
  #   outer PostgreSQL/SQLite/MySQL transaction.
  # - Cryptographically random 128-bit owner_token leases verified on every
  #   mark_processed / mark_failed / release_lease call so a failing worker can
  #   NEVER remove another worker's lease or a completed event.
  # - Automatic ownership-verified rollback + nested savepoint isolation in
  #   process_verified_webhook whenever the caller's handler raises or returns
  #   failure, preserving outer caller transaction health.
  class WebhookStore
    DEFAULT_CLAIM_TTL_SECONDS = 86_400 # 24 hours
    MIN_CLAIM_TTL_SECONDS = 60
    MAX_CLAIM_TTL_SECONDS = 2_592_000 # 30 days
    DEFAULT_LEASE_TIMEOUT_SECONDS = 300 # 5 minutes
    MIN_LEASE_TIMEOUT_SECONDS = 5
    MAX_LEASE_TIMEOUT_SECONDS = 86_400

    SHA256_LOWER_HEX_RE = /\A[0-9a-f]{64}\z/
    OWNER_TOKEN_HEX_RE = /\A[0-9a-f]{32}\z/
    CUSTOM_EVENT_TYPE_RE = /\A[a-z][a-z0-9_.-]{0,255}\z/
    TABLE_NAME_RE = /\A[a-z][a-z0-9_]{0,62}\z/

    LeaseResult = Struct.new(
      :acquired,
      :event_id,
      :owner_token,
      :reclaimed,
      :reason,
      :existing_status,
      :payload_mismatch,
      keyword_init: true
    ) do
      def acquired?
        acquired == true
      end

      def reclaimed?
        reclaimed == true
      end

      def payload_mismatch?
        payload_mismatch == true
      end
    end

    ProcessingResult = Struct.new(
      :status,
      :event,
      :event_id,
      :owner_token,
      :reason,
      :existing_status,
      :payload_mismatch,
      :result,
      keyword_init: true
    ) do
      def processed?
        status == :processed
      end

      def duplicate?
        status == :duplicate
      end

      def failed?
        status == :failed
      end
    end

    attr_reader :db, :table_name, :claim_ttl_seconds, :lease_timeout_seconds

    def self.generate_owner_token
      SecureRandom.hex(16)
    end

    def initialize(db, table_name: :paymos_webhook_events,
                   claim_ttl_seconds: DEFAULT_CLAIM_TTL_SECONDS,
                   lease_timeout_seconds: DEFAULT_LEASE_TIMEOUT_SECONDS,
                   clock: nil)
      unless db.respond_to?(:transaction) && db.respond_to?(:[])
        raise ConfigurationError, "A valid Sequel::Database instance is required."
      end

      @db = db
      @table_name = validate_table_identifier(table_name)

      unless claim_ttl_seconds.is_a?(Integer) &&
             claim_ttl_seconds >= MIN_CLAIM_TTL_SECONDS &&
             claim_ttl_seconds <= MAX_CLAIM_TTL_SECONDS
        raise ConfigurationError,
              "claim_ttl_seconds must be an integer between #{MIN_CLAIM_TTL_SECONDS} and #{MAX_CLAIM_TTL_SECONDS}."
      end
      unless lease_timeout_seconds.is_a?(Integer) &&
             lease_timeout_seconds >= MIN_LEASE_TIMEOUT_SECONDS &&
             lease_timeout_seconds <= MAX_LEASE_TIMEOUT_SECONDS
        raise ConfigurationError,
              "lease_timeout_seconds must be an integer between #{MIN_LEASE_TIMEOUT_SECONDS} and #{MAX_LEASE_TIMEOUT_SECONDS}."
      end

      unless clock.nil? || clock.respond_to?(:call)
        raise ConfigurationError, "clock must respond to #call."
      end

      @claim_ttl_seconds = claim_ttl_seconds
      @lease_timeout_seconds = lease_timeout_seconds
      @clock = clock || -> { Time.now.utc }
    end

    # Atomically acquires a 128-bit leased claim for event_id.
    def acquire_lease(event_id:, payload_sha256:, event_type: "webhook.event",
                      owner_token: nil, ttl_seconds: nil)
      clean_event_id = validate_event_id!(event_id)
      clean_hash = validate_payload_sha256!(payload_sha256)
      clean_event_type = validate_event_type!(event_type)
      clean_owner = owner_token.nil? ? self.class.generate_owner_token : validate_owner_token!(owner_token)

      ttl = ttl_seconds.nil? ? @claim_ttl_seconds : ttl_seconds
      unless ttl.is_a?(Integer) && ttl >= MIN_CLAIM_TTL_SECONDS && ttl <= MAX_CLAIM_TTL_SECONDS
        raise ValidationError,
              "ttl_seconds must be an integer between #{MIN_CLAIM_TTL_SECONDS} and #{MAX_CLAIM_TTL_SECONDS}."
      end

      now = current_utc_time
      expires_at = now + ttl
      ds = dataset

      @db.transaction(savepoint: true) do
        inserted = attempt_savepoint_insert(
          ds,
          event_id: clean_event_id,
          event_type: clean_event_type,
          payload_sha256: clean_hash,
          status: "processing",
          owner_token: clean_owner,
          received_at: now,
          processed_at: nil,
          expires_at: expires_at
        )

        if inserted
          next LeaseResult.new(
            acquired: true,
            event_id: clean_event_id,
            owner_token: clean_owner,
            reclaimed: false,
            reason: nil,
            existing_status: nil,
            payload_mismatch: false
          ).freeze
        end

        existing = ds.where(event_id: clean_event_id).first
        if existing.nil?
          # Rare race where conflicting row rolled back between INSERT and SELECT; retry once.
          if attempt_savepoint_insert(
            ds,
            event_id: clean_event_id,
            event_type: clean_event_type,
            payload_sha256: clean_hash,
            status: "processing",
            owner_token: clean_owner,
            received_at: now,
            processed_at: nil,
            expires_at: expires_at
          )
            next LeaseResult.new(
              acquired: true,
              event_id: clean_event_id,
              owner_token: clean_owner,
              reclaimed: false,
              reason: nil,
              existing_status: nil,
              payload_mismatch: false
            ).freeze
          end

          next LeaseResult.new(
            acquired: false,
            event_id: clean_event_id,
            owner_token: nil,
            reclaimed: false,
            reason: :in_progress,
            existing_status: "processing",
            payload_mismatch: false
          ).freeze
        end

        payload_mismatch = existing[:payload_sha256] != clean_hash
        existing_expires_at = coerce_utc_time(existing[:expires_at])
        existing_received_at = coerce_utc_time(existing[:received_at])
        is_expired = existing_expires_at <= now
        stale_cutoff = now - @lease_timeout_seconds
        is_stale_processing = (existing[:status] == "processing") && (existing_received_at <= stale_cutoff)

        if existing[:status] == "processed" && !is_expired
          next LeaseResult.new(
            acquired: false,
            event_id: clean_event_id,
            owner_token: nil,
            reclaimed: false,
            reason: :already_processed,
            existing_status: "processed",
            payload_mismatch: payload_mismatch
          ).freeze
        end

        same_owner = (clean_owner == existing[:owner_token])
        can_reclaim_expired = is_expired && !same_owner
        can_reclaim_failed = !is_expired && !payload_mismatch && existing[:status] == "failed" && !same_owner
        can_reclaim_stale = !is_expired && !payload_mismatch && is_stale_processing && !same_owner

        if can_reclaim_expired || can_reclaim_failed || can_reclaim_stale
          reclaim_ds = ds.where(
            event_id: clean_event_id,
            status: existing[:status],
            owner_token: existing[:owner_token]
          )
          if can_reclaim_expired
            reclaim_ds = reclaim_ds.where { expires_at <= now }
          elsif can_reclaim_failed
            reclaim_ds = reclaim_ds.where(payload_sha256: clean_hash)
          else
            reclaim_ds = reclaim_ds.where(payload_sha256: clean_hash).where { received_at <= stale_cutoff }
          end

          updated = reclaim_ds.update(
            event_type: clean_event_type,
            payload_sha256: clean_hash,
            status: "processing",
            owner_token: clean_owner,
            received_at: now,
            processed_at: nil,
            expires_at: expires_at
          )

          if updated == 1
            next LeaseResult.new(
              acquired: true,
              event_id: clean_event_id,
              owner_token: clean_owner,
              reclaimed: true,
              reason: nil,
              existing_status: nil,
              payload_mismatch: false
            ).freeze
          end

          latest = ds.where(event_id: clean_event_id).first
          if latest.nil?
            if attempt_savepoint_insert(
              ds,
              event_id: clean_event_id,
              event_type: clean_event_type,
              payload_sha256: clean_hash,
              status: "processing",
              owner_token: clean_owner,
              received_at: now,
              processed_at: nil,
              expires_at: expires_at
            )
              next LeaseResult.new(
                acquired: true,
                event_id: clean_event_id,
                owner_token: clean_owner,
                reclaimed: true,
                reason: nil,
                existing_status: nil,
                payload_mismatch: false
              ).freeze
            end
            latest = ds.where(event_id: clean_event_id).first
          end
          if latest
            latest_status = latest[:status]
            latest_mismatch = latest[:payload_sha256] != clean_hash
            latest_reason = if latest_status == "processed"
                              :already_processed
                            elsif latest_status == "failed" && latest_mismatch
                              :payload_mismatch
                            else
                              :in_progress
                            end
            next LeaseResult.new(
              acquired: false,
              event_id: clean_event_id,
              owner_token: nil,
              reclaimed: false,
              reason: latest_reason,
              existing_status: latest_status,
              payload_mismatch: latest_mismatch
            ).freeze
          end
        end

        deny_reason = if existing[:status] == "processed"
                        :already_processed
                      elsif existing[:status] == "failed" && payload_mismatch
                        :payload_mismatch
                      else
                        :in_progress
                      end

        LeaseResult.new(
          acquired: false,
          event_id: clean_event_id,
          owner_token: nil,
          reclaimed: false,
          reason: deny_reason,
          existing_status: existing[:status],
          payload_mismatch: payload_mismatch
        ).freeze
      end
    end

    # Marks an active processing lease as processed ONLY when owner_token matches.
    def mark_processed(event_id, owner_token)
      clean_event_id = validate_event_id!(event_id)
      clean_owner = validate_owner_token!(owner_token)
      now = current_utc_time

      updated = dataset.where(
        event_id: clean_event_id,
        owner_token: clean_owner,
        status: "processing"
      ).update(
        status: "processed",
        processed_at: now
      )
      updated == 1
    end

    # Marks an active processing lease as failed ONLY when owner_token matches.
    def mark_failed(event_id, owner_token)
      clean_event_id = validate_event_id!(event_id)
      clean_owner = validate_owner_token!(owner_token)

      updated = dataset.where(
        event_id: clean_event_id,
        owner_token: clean_owner,
        status: "processing"
      ).update(status: "failed")
      updated == 1
    end

    # Releases (deletes) an uncommitted processing lease ONLY when owner_token
    # matches and status is still "processing". Never removes another worker's
    # lease or an already-processed event.
    def release_lease(event_id, owner_token)
      clean_event_id = validate_event_id!(event_id)
      clean_owner = validate_owner_token!(owner_token)

      deleted = dataset.where(
        event_id: clean_event_id,
        owner_token: clean_owner,
        status: "processing"
      ).delete
      deleted == 1
    end

    # Deletes expired deduplication rows (expires_at <= now) and returns count.
    def prune_expired(now: nil)
      cutoff = now.nil? ? current_utc_time : coerce_utc_time(now)
      dataset.where { expires_at <= cutoff }.delete
    end

    # Verifies HTTP framing + X-Webhook-Signature + strict RFC 8259 JSON payload,
    # acquires a 128-bit lease on event_id, executes caller &handler inside a
    # nested savepoint, and automatically performs ownership-verified rollback
    # (release_lease) if the handler raises or returns failure (false or { ok: false }).
    #
    # Savepoint isolation guarantees that handler errors or rollbacks NEVER
    # corrupt an outer caller transaction.
    def process_verified_webhook(headers:, raw_body:, secret:, previous_secret: nil,
                                 method: "POST", query_string: "",
                                 max_age_seconds: WebhookVerifier::DEFAULT_TOLERANCE_SECONDS,
                                 max_future_skew_seconds: WebhookVerifier::DEFAULT_TOLERANCE_SECONDS,
                                 max_payload_bytes: WebhookVerifier::MAX_PAYLOAD_BYTES,
                                 now_unix: nil,
                                 require_known_event_type: false,
                                 ttl_seconds: nil,
                                 &handler)
      raise ArgumentError, "A webhook handler block is required." unless block_given?

      event = WebhookVerifier.verify_http_and_construct(
        method: method,
        headers: headers,
        raw_body: raw_body,
        secret: secret,
        previous_secret: previous_secret,
        query_string: query_string,
        max_age_seconds: max_age_seconds,
        max_future_skew_seconds: max_future_skew_seconds,
        max_payload_bytes: max_payload_bytes,
        now_unix: now_unix,
        require_known_event_type: require_known_event_type
      )

      payload_sha256 = WebhookVerifier.compute_payload_sha256(raw_body)
      lease = acquire_lease(
        event_id: event.event_id,
        payload_sha256: payload_sha256,
        event_type: event.event_type,
        ttl_seconds: ttl_seconds
      )

      unless lease.acquired?
        return ProcessingResult.new(
          status: :duplicate,
          event: event,
          event_id: event.event_id,
          owner_token: nil,
          reason: lease.reason,
          existing_status: lease.existing_status,
          payload_mismatch: lease.payload_mismatch,
          result: nil
        ).freeze
      end

      handler_result = nil
      handler_failed = false
      marked_processed = false

      begin
        @db.transaction(savepoint: true) do
          handler_result = invoke_handler(handler, event)
          if handler_indicated_failure?(handler_result)
            handler_failed = true
            raise Sequel::Rollback
          end

          unless mark_processed(event.event_id, lease.owner_token)
            raise LeaseLostError.new(
              "Webhook processing lease was lost before completion.",
              event_id: event.event_id
            )
          end
          marked_processed = true
        end
      ensure
        # Always release our 128-bit lease whenever the transaction did not
        # complete mark_processed (covers exceptions, Sequel::Rollback, return,
        # break, and throw without leaking processing claims).
        release_lease(event.event_id, lease.owner_token) unless marked_processed
      end

      unless marked_processed
        return ProcessingResult.new(
          status: :failed,
          event: event,
          event_id: event.event_id,
          owner_token: lease.owner_token,
          reason: handler_failed ? :handler_failed : :handler_rolled_back,
          existing_status: nil,
          payload_mismatch: false,
          result: handler_result
        ).freeze
      end

      ProcessingResult.new(
        status: :processed,
        event: event,
        event_id: event.event_id,
        owner_token: lease.owner_token,
        reason: nil,
        existing_status: "processed",
        payload_mismatch: false,
        result: handler_result
      ).freeze
    end

    private

    def dataset
      @db[@table_name]
    end

    def current_utc_time
      coerce_utc_time(@clock.call)
    end

    def coerce_utc_time(val)
      case val
      when Time
        val.utc
      when DateTime
        val.to_time.utc
      when String
        begin
          Time.parse(val).utc
        rescue ArgumentError
          raise ValidationError, "Timestamp string is invalid."
        end
      else
        raise ValidationError, "Timestamp value must be a Time."
      end
    end

    def attempt_savepoint_insert(ds, row)
      @db.transaction(savepoint: true) do
        ds.insert(row)
      end
      true
    rescue Sequel::UniqueConstraintViolation
      false
    end

    def invoke_handler(handler, event)
      if handler.arity == 1 || handler.arity == -1
        handler.call(event)
      else
        handler.call(event, @db)
      end
    end

    def handler_indicated_failure?(val)
      return true if val == false
      return true if val.is_a?(Hash) && (val[:ok] == false || val["ok"] == false)
      return true if val.respond_to?(:failure?) && val.failure? == true

      false
    end

    def validate_table_identifier(name)
      if name.is_a?(Sequel::LiteralString)
        raise ConfigurationError, "table_name must not be a Sequel::LiteralString."
      end

      if name.is_a?(Sequel::SQL::QualifiedIdentifier)
        tbl = name.table
        col = name.column
        if tbl.is_a?(Sequel::LiteralString) || col.is_a?(Sequel::LiteralString)
          raise ConfigurationError, "Qualified table_name components must not be Sequel::LiteralString."
        end
        tbl_str = tbl.is_a?(Symbol) ? tbl.to_s : tbl
        col_str = col.is_a?(Symbol) ? col.to_s : col
        unless tbl_str.is_a?(String) && Migration::SCHEMA_NAME_RE.match?(tbl_str)
          raise ConfigurationError, "Qualified schema name must match /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/."
        end
        unless col_str.is_a?(String) && TABLE_NAME_RE.match?(col_str)
          raise ConfigurationError, "Qualified table name must match /^[a-z][a-z0-9_]{0,62}$/."
        end

        return Sequel.qualify(tbl_str.to_sym, col_str.to_sym)
      end

      str = name.is_a?(Symbol) ? name.to_s : name
      unless str.is_a?(String) && TABLE_NAME_RE.match?(str)
        raise ConfigurationError, "table_name must match /^[a-z][a-z0-9_]{0,62}$/."
      end

      str.to_sym
    end

    def validate_event_id!(event_id)
      unless WebhookVerifier.valid_webhook_identifier?(event_id) &&
             Redactor.printable_ascii_only?(event_id) &&
             !event_id.include?("/") && !event_id.include?("\\")
        raise ValidationError, "event_id must be a non-empty printable ASCII identifier without slashes."
      end

      event_id
    end

    def validate_payload_sha256!(hash)
      unless hash.is_a?(String) && SHA256_LOWER_HEX_RE.match?(hash)
        raise ValidationError, "payload_sha256 must be a 64-character lowercase hex SHA-256 digest."
      end

      hash
    end

    def validate_owner_token!(token)
      unless token.is_a?(String) && OWNER_TOKEN_HEX_RE.match?(token)
        raise ValidationError, "owner_token must be a 32-character lowercase hex string."
      end

      token
    end

    def validate_event_type!(event_type)
      unless event_type.is_a?(String) && !event_type.empty? && event_type.bytesize <= 256 &&
             (Catalog.webhook_event_type?(event_type) || CUSTOM_EVENT_TYPE_RE.match?(event_type))
        raise ValidationError, "event_type must be a canonical Paymos event or match /^[a-z][a-z0-9_.-]{0,255}$/."
      end

      event_type
    end
  end
end
