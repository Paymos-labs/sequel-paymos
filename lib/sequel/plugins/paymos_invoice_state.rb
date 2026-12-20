# frozen_string_literal: true

require "sequel"
require_relative "../../sequel_paymos/version"
require_relative "../../sequel_paymos/errors"
require_relative "../../sequel_paymos/redactor"
require_relative "../../sequel_paymos/catalog"

module Sequel
  module Plugins
    # Genuine Sequel 5 model plugin for Paymos invoice state integrity.
    #
    # Usage:
    #   class PaymosInvoice < Sequel::Model(:paymos_invoices)
    #     plugin :optimistic_locking, lock_column: :lock_version
    #     plugin :paymos_invoice_state
    #   end
    #
    # Enforces on BOTH instance saves/updates AND dataset bulk operations
    # (update, insert, multi_insert, import, insert_conflict, replace):
    # - Exact 9 Paymos wire InvoiceStatus values:
    #     awaiting_client, awaiting_payment, confirming, underpaid_waiting,
    #     paid, paid_over, underpaid, expired, cancelled
    # - Monotonic lifecycle transitions (blocking regressions out of terminal
    #   states paid/paid_over/underpaid/expired/cancelled AND backward open-phase
    #   regressions), reinforced with atomic SQL WHERE guards and FOR UPDATE
    #   locking on non-SQLite adapters.
    # - Immutable is_test once persisted (prevents sandbox-to-live promotion).
    # - Immutable financial/payment columns once terminal AND immutable
    #   financial identity columns when transitioning into a terminal status.
    # - Exact canonical uppercase currency codes, decimal minor units, Hosted
    #   Checkout URL allowlist, and :optimistic_locking (lock_version) support.
    module PaymosInvoiceState
      DEFAULT_IMMUTABLE_TERMINAL_COLUMNS = %i[
        invoice_id
        project_id
        external_order_id
        amount_decimal
        currency
        payment_url
        network
        asset
      ].freeze

      FINANCIAL_IDENTITY_COLUMNS = %i[
        invoice_id
        project_id
        external_order_id
        amount_decimal
        currency
      ].freeze

      SAFE_COLUMN_NAME_RE = /\A[a-z_][a-z0-9_]*\z/
      SAFE_CONFLICT_ACTIONS = %w[ignore abort fail rollback].freeze
      SAFE_CONFLICT_HASH_KEYS = %i[target constraint conflict_action update update_where].freeze

      def self.apply(model, opts = Sequel::OPTS)
        model.plugin :dirty
        model.unrestrict_primary_key unless opts[:unrestrict_primary_key] == false
      end

      def self.configure(model, opts = Sequel::OPTS)
        existing = model.instance_variable_get(:@paymos_invoice_state_opts) || {}
        merged = {
          status_column: (opts.fetch(:status_column, existing[:status_column] || :status)).to_sym,
          is_test_column: (opts.fetch(:is_test_column, existing[:is_test_column] || :is_test)).to_sym,
          invoice_id_column: (opts.fetch(:invoice_id_column, existing[:invoice_id_column] || :invoice_id)).to_sym,
          amount_column: (opts.fetch(:amount_column, existing[:amount_column] || :amount_decimal)).to_sym,
          currency_column: (opts.fetch(:currency_column, existing[:currency_column] || :currency)).to_sym,
          payment_url_column: (opts.fetch(:payment_url_column, existing[:payment_url_column] || :payment_url)).to_sym,
          lock_version_column: (opts.fetch(:lock_version_column, existing[:lock_version_column] || :lock_version)).to_sym,
          immutable_terminal_columns: Array(
            opts.fetch(:immutable_terminal_columns, existing[:immutable_terminal_columns] || DEFAULT_IMMUTABLE_TERMINAL_COLUMNS)
          ).map(&:to_sym).freeze
        }.freeze
        model.instance_variable_set(:@paymos_invoice_state_opts, merged)
      end

      # Shared normalization and validation helpers used by InstanceMethods and DatasetMethods.
      module Helpers
        module_function

        def plain_column_name(raw)
          return nil if raw.is_a?(Sequel::LiteralString)
          return raw.to_s if raw.is_a?(Symbol)
          return raw if raw.is_a?(String)

          nil
        end

        # Strictly normalizes column keys to lowercase symbols matching
        # /^[a-z_][a-z0-9_]*$/, rejecting Sequel::LiteralString, raw SQL
        # expressions, spaces, and punctuation.
        def normalize_column_key(key)
          return nil if key.is_a?(Sequel::LiteralString)

          raw = case key
                when Symbol
                  key.to_s
                when String
                  key
                when Sequel::SQL::Identifier
                  plain_column_name(key.value)
                when Sequel::SQL::QualifiedIdentifier
                  tbl = plain_column_name(key.table)
                  col = plain_column_name(key.column)
                  return nil if tbl.nil? || col.nil?
                  return nil unless SAFE_COLUMN_NAME_RE.match?(tbl.downcase)

                  col
                end
          return nil if raw.nil?

          lowered = raw.downcase
          return nil unless SAFE_COLUMN_NAME_RE.match?(lowered)

          lowered.to_sym
        end

        def canonical_instance_key?(key)
          return false if key.is_a?(Sequel::LiteralString)

          if key.is_a?(Symbol)
            s = key.to_s
            s == s.downcase && SAFE_COLUMN_NAME_RE.match?(s)
          else
            false
          end
        end

        def coerce_strict_bool(val)
          return true if val == true
          return false if val == false

          :invalid
        end

        def coerce_db_bool(val)
          return true if val == true || val == 1 || val == "t" || val == "true"
          return false if val == false || val == 0 || val == "f" || val == "false"

          val
        end

        def sql_expression?(val)
          val.is_a?(Sequel::SQL::Expression) || val.is_a?(Sequel::LiteralString)
        end

        def normalize_and_dedupe_hash!(raw_hash, error_class:)
          unless raw_hash.is_a?(Hash)
            raise error_class, "Attributes must be provided as a Hash."
          end

          normalized = {}
          raw_hash.each do |raw_key, val|
            sym = normalize_column_key(raw_key)
            if sym.nil?
              raise error_class, "Disallowed or non-canonical column key on PaymosInvoiceState."
            end
            if normalized.key?(sym)
              raise error_class, "Duplicate normalized column key #{sym} on PaymosInvoiceState."
            end

            normalized[sym] = val
          end
          normalized
        end
      end

      module ClassMethods
        Plugins.inherited_instance_variables(self, :@paymos_invoice_state_opts => :dup)

        Plugins.def_dataset_methods(
          self,
          %i[
            open_invoices
            settled_invoices
            terminal_invoices
            live_invoices
            sandbox_invoices
            with_status
          ]
        )

        def paymos_invoice_state_opts
          @paymos_invoice_state_opts
        end

        def paymos_has_column?(col)
          columns.include?(col)
        end
      end

      module InstanceMethods
        def []=(col, val)
          if col.is_a?(Sequel::LiteralString) ||
             ((col.is_a?(Symbol) || col.is_a?(String)) && col.to_s != col.to_s.downcase)
            raise SequelPaymos::ImmutableAttributeError,
                  "Non-canonical or mixed-case column key #{col.inspect} is disallowed on PaymosInvoiceState."
          end

          super
        end

        def terminal?
          SequelPaymos::Catalog.terminal_invoice_status?(paymos_status_value)
        end

        def settled?
          SequelPaymos::Catalog.settled_invoice_status?(paymos_status_value)
        end

        def open?
          SequelPaymos::Catalog.invoice_status_category(paymos_status_value) == :open
        end

        def failed?
          SequelPaymos::Catalog.invoice_status_category(paymos_status_value) == :failed
        end

        def status_category
          SequelPaymos::Catalog.invoice_status_category(paymos_status_value)
        end

        def can_transition_to?(new_status)
          SequelPaymos::Catalog.can_transition_invoice_status?(paymos_status_value, new_status)
        end

        def sandbox?
          col = model.paymos_invoice_state_opts[:is_test_column]
          model.paymos_has_column?(col) ? Helpers.coerce_db_bool(self[col]) == true : false
        end

        def live?
          !sandbox?
        end

        def validate
          super
          check_instance_keys_canonical!(add_errors: true)

          opts = model.paymos_invoice_state_opts
          status_col = opts[:status_column]
          is_test_col = opts[:is_test_column]
          inv_id_col = opts[:invoice_id_column]
          amount_col = opts[:amount_column]
          currency_col = opts[:currency_column]
          url_col = opts[:payment_url_column]

          if model.paymos_has_column?(status_col)
            st = self[status_col]
            unless SequelPaymos::Catalog.invoice_status?(st)
              errors.add(status_col, "must be one of the 9 canonical Paymos wire InvoiceStatus values")
            end
          end

          if model.paymos_has_column?(inv_id_col) && !self[inv_id_col].nil?
            begin
              SequelPaymos::Catalog.validate_invoice_id(self[inv_id_col])
            rescue SequelPaymos::ValidationError => e
              errors.add(inv_id_col, e.message)
            end
          end

          if model.paymos_has_column?(currency_col) && !self[currency_col].nil?
            unless SequelPaymos::Catalog.canonical_currency?(self[currency_col])
              errors.add(currency_col, "must be a canonical uppercase Paymos crypto asset or ISO 4217 fiat currency")
            end
          end

          if model.paymos_has_column?(amount_col) && model.paymos_has_column?(currency_col) &&
             !self[amount_col].nil? && !self[currency_col].nil? &&
             SequelPaymos::Catalog.canonical_currency?(self[currency_col])
            begin
              SequelPaymos::Catalog.validate_decimal_amount(self[amount_col], self[currency_col])
            rescue SequelPaymos::ValidationError => e
              errors.add(amount_col, e.message)
            end
          end

          if model.paymos_has_column?(url_col) && !self[url_col].nil?
            expected_id = model.paymos_has_column?(inv_id_col) ? self[inv_id_col] : nil
            begin
              SequelPaymos::Catalog.validate_checkout_url(self[url_col], expected_invoice_id: expected_id)
            rescue SequelPaymos::ValidationError => e
              errors.add(url_col, e.message)
            end
          end

          if model.paymos_has_column?(is_test_col) && !self[is_test_col].nil?
            if Helpers.coerce_strict_bool(self[is_test_col]) == :invalid
              errors.add(is_test_col, "must be a boolean (true or false)")
            end
          end

          return if new?

          if model.paymos_has_column?(is_test_col) && column_changed?(is_test_col)
            prev_bool = Helpers.coerce_db_bool(initial_value(is_test_col))
            curr_bool = Helpers.coerce_db_bool(self[is_test_col])
            if prev_bool != curr_bool
              errors.add(is_test_col, "is immutable once persisted (sandbox-to-live promotion is forbidden)")
            end
          end

          if model.paymos_has_column?(status_col)
            prev_status = initial_value(status_col)
            curr_status = self[status_col]
            if column_changed?(status_col) &&
               !SequelPaymos::Catalog.can_transition_invoice_status?(prev_status, curr_status)
              errors.add(status_col, "cannot regress monotonically from #{prev_status.inspect} to #{curr_status.inspect}")
            end

            if SequelPaymos::Catalog.terminal_invoice_status?(prev_status)
              opts[:immutable_terminal_columns].each do |col|
                next unless model.paymos_has_column?(col) && column_changed?(col)

                errors.add(col, "is immutable once invoice has reached terminal status #{prev_status.inspect}")
              end
            elsif SequelPaymos::Catalog.terminal_invoice_status?(curr_status)
              FINANCIAL_IDENTITY_COLUMNS.each do |col|
                next unless model.paymos_has_column?(col) && column_changed?(col)

                errors.add(col, "cannot be mutated while transitioning into terminal status #{curr_status.inspect}")
              end
            end
          end
        end

        def before_create
          now = Time.now.utc
          self[:created_at] = now if model.paymos_has_column?(:created_at) && self[:created_at].nil?
          self[:updated_at] = now if model.paymos_has_column?(:updated_at) && self[:updated_at].nil?
          enforce_paymos_invoice_invariants!(creating: true)
          super
        end

        def before_update
          if model.paymos_has_column?(:updated_at) && !column_changed?(:updated_at)
            self[:updated_at] = Time.now.utc
          end
          enforce_paymos_invoice_invariants!(creating: false)
          super
        end

        private

        def paymos_status_value
          self[model.paymos_invoice_state_opts[:status_column]]
        end

        def check_instance_keys_canonical!(add_errors:)
          values.each_key do |k|
            next if Helpers.canonical_instance_key?(k)

            if add_errors
              errors.add(:base, "contains disallowed or mixed-case column key #{k.inspect}")
            else
              raise SequelPaymos::ImmutableAttributeError,
                    "Disallowed or mixed-case column key #{k.inspect} on PaymosInvoiceState."
            end
          end
        end

        # Hard fail-closed enforcement executed on before_create / before_update
        # so even save(validate: false) can NEVER bypass Paymos invariants.
        def enforce_paymos_invoice_invariants!(creating:)
          check_instance_keys_canonical!(add_errors: false)

          opts = model.paymos_invoice_state_opts
          status_col = opts[:status_column]
          is_test_col = opts[:is_test_column]
          inv_id_col = opts[:invoice_id_column]
          amount_col = opts[:amount_column]
          currency_col = opts[:currency_column]
          url_col = opts[:payment_url_column]

          if model.paymos_has_column?(status_col)
            curr_status = self[status_col]
            unless SequelPaymos::Catalog.invoice_status?(curr_status)
              raise SequelPaymos::ValidationError,
                    "Invalid Paymos InvoiceStatus: #{SequelPaymos::Redactor.sanitize_for_display(curr_status.to_s)}"
            end
          end

          if model.paymos_has_column?(is_test_col)
            curr_is_test = self[is_test_col]
            if !curr_is_test.nil? && Helpers.coerce_strict_bool(curr_is_test) == :invalid
              raise SequelPaymos::ValidationError, "is_test must be a boolean (true or false)."
            end
          end

          if model.paymos_has_column?(inv_id_col) && !self[inv_id_col].nil?
            SequelPaymos::Catalog.validate_invoice_id(self[inv_id_col])
          end

          if model.paymos_has_column?(currency_col) && !self[currency_col].nil?
            unless SequelPaymos::Catalog.canonical_currency?(self[currency_col])
              raise SequelPaymos::ValidationError, "Invoice currency must be a canonical uppercase Paymos currency code."
            end
          end

          if model.paymos_has_column?(amount_col) && model.paymos_has_column?(currency_col) &&
             !self[amount_col].nil? && !self[currency_col].nil?
            SequelPaymos::Catalog.validate_decimal_amount(self[amount_col], self[currency_col])
          end

          if model.paymos_has_column?(url_col) && !self[url_col].nil?
            expected_id = model.paymos_has_column?(inv_id_col) ? self[inv_id_col] : nil
            SequelPaymos::Catalog.validate_checkout_url(self[url_col], expected_invoice_id: expected_id)
          end

          return if creating

          if model.paymos_has_column?(is_test_col) && column_changed?(is_test_col)
            prev_bool = Helpers.coerce_db_bool(initial_value(is_test_col))
            curr_bool = Helpers.coerce_db_bool(self[is_test_col])
            if prev_bool != curr_bool
              raise SequelPaymos::ImmutableAttributeError.new(
                "Cannot mutate immutable #{is_test_col} flag on persisted Paymos invoice (sandbox-to-live promotion is forbidden).",
                columns: [is_test_col]
              )
            end
          end

          if model.paymos_has_column?(status_col)
            prev_status = initial_value(status_col)
            curr_status = self[status_col]

            if column_changed?(status_col) &&
               !SequelPaymos::Catalog.can_transition_invoice_status?(prev_status, curr_status)
              raise SequelPaymos::InvalidStateTransitionError.new(
                "Monotonic Paymos invoice state violation: cannot transition from #{prev_status.inspect} to #{curr_status.inspect}.",
                from_status: prev_status,
                to_status: curr_status
              )
            end

            if SequelPaymos::Catalog.terminal_invoice_status?(prev_status)
              mutated = opts[:immutable_terminal_columns].select do |col|
                model.paymos_has_column?(col) && column_changed?(col)
              end
              unless mutated.empty?
                raise SequelPaymos::ImmutableAttributeError.new(
                  "Cannot mutate financial/payment columns (#{mutated.join(', ')}) on terminal Paymos invoice (#{prev_status}).",
                  columns: mutated
                )
              end
            elsif SequelPaymos::Catalog.terminal_invoice_status?(curr_status)
              mutated = FINANCIAL_IDENTITY_COLUMNS.select do |col|
                model.paymos_has_column?(col) && column_changed?(col)
              end
              unless mutated.empty?
                raise SequelPaymos::ImmutableAttributeError.new(
                  "Cannot mutate financial identity columns (#{mutated.join(', ')}) when transitioning into terminal status #{curr_status}.",
                  columns: mutated
                )
              end
            end
          end
        end
      end

      module DatasetMethods
        def open_invoices
          where(model.paymos_invoice_state_opts[:status_column] => SequelPaymos::Catalog::OPEN_INVOICE_STATUSES)
        end

        def settled_invoices
          where(model.paymos_invoice_state_opts[:status_column] => SequelPaymos::Catalog::SETTLED_INVOICE_STATUSES)
        end

        def terminal_invoices
          where(model.paymos_invoice_state_opts[:status_column] => SequelPaymos::Catalog::TERMINAL_INVOICE_STATUSES)
        end

        def live_invoices
          where(model.paymos_invoice_state_opts[:is_test_column] => false)
        end

        def sandbox_invoices
          where(model.paymos_invoice_state_opts[:is_test_column] => true)
        end

        def with_status(status)
          unless SequelPaymos::Catalog.invoice_status?(status)
            raise SequelPaymos::ValidationError, "Unknown Paymos InvoiceStatus."
          end

          where(model.paymos_invoice_state_opts[:status_column] => status)
        end

        # Strictly allows ONLY non-overwriting conflict actions (:ignore, :abort,
        # :fail, :rollback, or PG DO NOTHING). Rejects :replace, :update, and any
        # unknown conflict option.
        def insert_conflict(opts = Sequel::OPTS)
          if opts.equal?(Sequel::OPTS)
            return super
          elsif (opts.is_a?(Symbol) || opts.is_a?(String)) && !opts.is_a?(Sequel::LiteralString)
            unless SAFE_CONFLICT_ACTIONS.include?(opts.to_s.downcase)
              raise SequelPaymos::InvalidStateTransitionError,
                    "insert_conflict(#{opts.inspect}) is disallowed on PaymosInvoiceState models because it can overwrite terminal invoices."
            end
            return super
          elsif opts.is_a?(Hash)
            opts.each do |k, v|
              sym = Helpers.normalize_column_key(k)
              unless sym && SAFE_CONFLICT_HASH_KEYS.include?(sym)
                raise SequelPaymos::InvalidStateTransitionError,
                      "Unsupported insert_conflict option #{k.inspect} on PaymosInvoiceState models."
              end
              if (sym == :update || sym == :update_where) && !v.nil?
                raise SequelPaymos::InvalidStateTransitionError,
                      "insert_conflict with :#{sym} is disallowed on PaymosInvoiceState models because it can bypass monotonic terminal state protection."
              end
              if sym == :conflict_action && !v.nil?
                if v.is_a?(Sequel::LiteralString) || !SAFE_CONFLICT_ACTIONS.include?(v.to_s.downcase)
                  raise SequelPaymos::InvalidStateTransitionError,
                        "insert_conflict conflict_action #{v.inspect} is disallowed on PaymosInvoiceState models."
                end
              end
            end
            return super
          end

          raise SequelPaymos::InvalidStateTransitionError,
                "Unsupported insert_conflict mode on PaymosInvoiceState models."
        end

        # Blocks SQLite/MySQL REPLACE INTO which silently overwrites terminal rows.
        def replace(*_args)
          raise SequelPaymos::InvalidStateTransitionError,
                "replace is disallowed on PaymosInvoiceState models because it can overwrite terminal invoices."
        end

        def insert(*values, &block)
          if values.length == 1 && values[0].is_a?(Hash)
            normalized = validate_paymos_invoice_insert_row!(values[0])
            return super(normalized, &block)
          elsif values.length == 2 && values[0].is_a?(Array) && values[1].is_a?(Array)
            cols = values[0]
            vals = values[1]
            if cols.length != vals.length
              raise SequelPaymos::ValidationError, "Insert columns and values length mismatch."
            end

            row_hash = {}
            cols.each_with_index do |c, idx|
              sym = Helpers.normalize_column_key(c)
              raise SequelPaymos::ImmutableAttributeError, "Invalid insert column #{c.inspect}." if sym.nil?
              raise SequelPaymos::ImmutableAttributeError, "Duplicate insert column #{sym}." if row_hash.key?(sym)

              row_hash[sym] = vals[idx]
            end
            normalized = validate_paymos_invoice_insert_row!(row_hash)
            return super(normalized.keys, normalized.values, &block)
          elsif values.length == 1 && values[0].is_a?(Sequel::Model)
            validate_paymos_invoice_insert_row!(values[0].values)
            return super(*values, &block)
          end

          raise SequelPaymos::ValidationError,
                "Direct raw SQL or positional dataset inserts are disallowed on PaymosInvoiceState; pass a validated attribute Hash."
        end

        def multi_insert(hashes, opts = Sequel::OPTS, &block)
          unless hashes.is_a?(Array)
            raise SequelPaymos::ValidationError, "multi_insert requires an Array of attribute Hashes."
          end

          normalized_hashes = hashes.map { |h| validate_paymos_invoice_insert_row!(h) }
          super(normalized_hashes, opts, &block)
        end

        def import(columns, values, opts = Sequel::OPTS, &block)
          unless columns.is_a?(Array) && values.is_a?(Array)
            raise SequelPaymos::ValidationError, "import requires column and value Arrays on PaymosInvoiceState."
          end

          norm_cols = []
          seen = {}
          columns.each do |c|
            sym = Helpers.normalize_column_key(c)
            raise SequelPaymos::ImmutableAttributeError, "Invalid import column #{c.inspect}." if sym.nil?
            raise SequelPaymos::ImmutableAttributeError, "Duplicate import column #{sym}." if seen.key?(sym)

            seen[sym] = true
            norm_cols << sym
          end

          values.each do |row_vals|
            unless row_vals.is_a?(Array) && row_vals.length == norm_cols.length
              raise SequelPaymos::ValidationError, "Each import row must match the column list length."
            end

            row_hash = {}
            norm_cols.each_with_index { |col, idx| row_hash[col] = row_vals[idx] }
            validate_paymos_invoice_insert_row!(row_hash)
          end

          super(norm_cols, values, opts, &block)
        end

        # Enforces monotonic terminal-state transitions, immutable is_test,
        # immutable terminal financial/payment columns, exact canonical currency,
        # and atomic SQL WHERE / FOR UPDATE guards on EVERY dataset update.
        def update(values = Sequel::OPTS)
          return super(values) if @opts[:paymos_guarded]

          unless values.is_a?(Hash)
            raise SequelPaymos::ImmutableAttributeError,
                  "Raw SQL dataset updates are disallowed on PaymosInvoiceState models; pass an attribute Hash."
          end
          return super(values) if values.empty?

          opts = model.paymos_invoice_state_opts
          status_col = opts[:status_column]
          is_test_col = opts[:is_test_column]
          inv_id_col = opts[:invoice_id_column]
          amount_col = opts[:amount_column]
          currency_col = opts[:currency_column]
          url_col = opts[:payment_url_column]
          immutable_cols = opts[:immutable_terminal_columns]

          normalized = Helpers.normalize_and_dedupe_hash!(
            values,
            error_class: SequelPaymos::ImmutableAttributeError
          )

          protected_cols = ([status_col, is_test_col, inv_id_col, amount_col, currency_col, url_col] + immutable_cols).uniq
          protected_cols.each do |col|
            next unless normalized.key?(col)

            if Helpers.sql_expression?(normalized[col])
              raise SequelPaymos::ImmutableAttributeError.new(
                "SQL expressions are not permitted when updating protected column #{col}.",
                columns: [col]
              )
            end
          end

          # Static validation on supplied update values before inspecting rows.
          if normalized.key?(status_col)
            new_status = normalized[status_col]
            unless SequelPaymos::Catalog.invoice_status?(new_status)
              raise SequelPaymos::ValidationError,
                    "Invalid Paymos InvoiceStatus: #{SequelPaymos::Redactor.sanitize_for_display(new_status.to_s)}"
            end
          end

          if normalized.key?(is_test_col)
            if Helpers.coerce_strict_bool(normalized[is_test_col]) == :invalid
              raise SequelPaymos::ValidationError, "is_test must be a boolean (true or false)."
            end
          end

          if normalized.key?(inv_id_col)
            SequelPaymos::Catalog.validate_invoice_id(normalized[inv_id_col])
          end

          if normalized.key?(currency_col)
            unless SequelPaymos::Catalog.canonical_currency?(normalized[currency_col])
              raise SequelPaymos::ValidationError, "Invoice currency must be a canonical uppercase Paymos currency code."
            end
          end

          cols_to_fetch = ([status_col, is_test_col, inv_id_col, amount_col, currency_col, url_col] + immutable_cols)
                          .uniq
                          .select { |c| model.paymos_has_column?(c) }

          db.transaction(savepoint: :only) do
            fetch_ds = db.database_type == :sqlite ? naked : naked.for_update
            rows = fetch_ds.select(*cols_to_fetch).all
            next clone(paymos_guarded: true).update(normalized) if rows.empty?

            rows.each do |row|
              persisted_status = row[status_col]
              next_status = normalized.key?(status_col) ? normalized[status_col] : persisted_status

              if normalized.key?(is_test_col) && model.paymos_has_column?(is_test_col)
                prev_bool = Helpers.coerce_db_bool(row[is_test_col])
                next_bool = Helpers.coerce_strict_bool(normalized[is_test_col])
                if prev_bool != next_bool
                  raise SequelPaymos::ImmutableAttributeError.new(
                    "Cannot mutate immutable #{is_test_col} flag in bulk update (sandbox-to-live promotion is forbidden).",
                    columns: [is_test_col]
                  )
                end
              end

              if normalized.key?(status_col) && model.paymos_has_column?(status_col)
                unless SequelPaymos::Catalog.can_transition_invoice_status?(persisted_status, next_status)
                  raise SequelPaymos::InvalidStateTransitionError.new(
                    "Monotonic Paymos invoice state violation in bulk update: cannot transition from #{persisted_status.inspect} to #{next_status.inspect}.",
                    from_status: persisted_status,
                    to_status: next_status
                  )
                end
              end

              if SequelPaymos::Catalog.terminal_invoice_status?(persisted_status)
                mutated = immutable_cols.select do |col|
                  normalized.key?(col) && model.paymos_has_column?(col) && normalized[col] != row[col]
                end
                unless mutated.empty?
                  raise SequelPaymos::ImmutableAttributeError.new(
                    "Cannot mutate financial/payment columns (#{mutated.join(', ')}) on terminal Paymos invoice (#{persisted_status}) in bulk update.",
                    columns: mutated
                  )
                end
              elsif SequelPaymos::Catalog.terminal_invoice_status?(next_status)
                mutated = FINANCIAL_IDENTITY_COLUMNS.select do |col|
                  normalized.key?(col) && model.paymos_has_column?(col) && normalized[col] != row[col]
                end
                unless mutated.empty?
                  raise SequelPaymos::ImmutableAttributeError.new(
                    "Cannot mutate financial identity columns (#{mutated.join(', ')}) while transitioning into terminal status #{next_status} in bulk update.",
                    columns: mutated
                  )
                end
              end

              if (normalized.key?(amount_col) || normalized.key?(currency_col)) &&
                 model.paymos_has_column?(amount_col) && model.paymos_has_column?(currency_col)
                eff_amount = normalized.key?(amount_col) ? normalized[amount_col] : row[amount_col]
                eff_currency = normalized.key?(currency_col) ? normalized[currency_col] : row[currency_col]
                SequelPaymos::Catalog.validate_decimal_amount(eff_amount, eff_currency)
              end

              if (normalized.key?(url_col) || normalized.key?(inv_id_col)) && model.paymos_has_column?(url_col)
                eff_url = normalized.key?(url_col) ? normalized[url_col] : row[url_col]
                eff_id = normalized.key?(inv_id_col) ? normalized[inv_id_col] : row[inv_id_col]
                unless eff_url.nil?
                  SequelPaymos::Catalog.validate_checkout_url(eff_url, expected_invoice_id: eff_id)
                end
              end
            end

            target_ds = self
            if normalized.key?(status_col) && model.paymos_has_column?(status_col)
              blocked_terminals = SequelPaymos::Catalog::TERMINAL_INVOICE_STATUSES - [normalized[status_col]]
              target_ds = target_ds.exclude(status_col => blocked_terminals)
            end
            target_ds.clone(paymos_guarded: true).update(normalized)
          end
        end

        private

        def validate_paymos_invoice_insert_row!(raw_row)
          normalized = Helpers.normalize_and_dedupe_hash!(
            raw_row,
            error_class: SequelPaymos::ImmutableAttributeError
          )

          opts = model.paymos_invoice_state_opts
          status_col = opts[:status_column]
          is_test_col = opts[:is_test_column]
          inv_id_col = opts[:invoice_id_column]
          amount_col = opts[:amount_column]
          currency_col = opts[:currency_column]
          url_col = opts[:payment_url_column]

          protected_cols = ([status_col, is_test_col, inv_id_col, amount_col, currency_col, url_col] +
                            opts[:immutable_terminal_columns]).uniq
          protected_cols.each do |col|
            next unless normalized.key?(col)

            if Helpers.sql_expression?(normalized[col])
              raise SequelPaymos::ImmutableAttributeError.new(
                "SQL expressions are not permitted when inserting protected column #{col}.",
                columns: [col]
              )
            end
          end

          if normalized.key?(status_col) && !normalized[status_col].nil?
            unless SequelPaymos::Catalog.invoice_status?(normalized[status_col])
              raise SequelPaymos::ValidationError, "Invalid Paymos InvoiceStatus on insert."
            end
          end

          if normalized.key?(is_test_col) && !normalized[is_test_col].nil?
            if Helpers.coerce_strict_bool(normalized[is_test_col]) == :invalid
              raise SequelPaymos::ValidationError, "is_test must be a boolean (true or false)."
            end
          end

          if normalized.key?(inv_id_col) && !normalized[inv_id_col].nil?
            SequelPaymos::Catalog.validate_invoice_id(normalized[inv_id_col])
          end

          if normalized.key?(:project_id) && !normalized[:project_id].nil?
            SequelPaymos::Catalog.validate_resource_id(normalized[:project_id], label: "project ID")
          end

          if normalized.key?(:external_order_id) && !normalized[:external_order_id].nil?
            SequelPaymos::Catalog.validate_resource_id(normalized[:external_order_id], label: "external order ID")
          end

          if normalized.key?(currency_col) && !normalized[currency_col].nil?
            unless SequelPaymos::Catalog.canonical_currency?(normalized[currency_col])
              raise SequelPaymos::ValidationError, "Invoice currency must be a canonical uppercase Paymos currency code."
            end
          end

          if normalized.key?(amount_col) && !normalized[amount_col].nil?
            cur = normalized[currency_col]
            unless SequelPaymos::Catalog.canonical_currency?(cur)
              raise SequelPaymos::ValidationError, "Invoice insert with amount requires a canonical uppercase currency."
            end

            SequelPaymos::Catalog.validate_decimal_amount(normalized[amount_col], cur)
          end

          if normalized.key?(url_col) && !normalized[url_col].nil?
            SequelPaymos::Catalog.validate_checkout_url(
              normalized[url_col],
              expected_invoice_id: normalized[inv_id_col]
            )
          end

          normalized
        end
      end
    end
  end
end
