# frozen_string_literal: true

require "sequel"
require_relative "../../sequel_paymos/version"
require_relative "../../sequel_paymos/errors"
require_relative "../../sequel_paymos/redactor"
require_relative "../../sequel_paymos/catalog"

module Sequel
  module Plugins
    # Genuine Sequel 5 model plugin for Paymos Payment Channels and Payment
    # Channel Deposits.
    #
    # Usage:
    #   class PaymosPaymentChannel < Sequel::Model(:paymos_payment_channels)
    #     plugin :paymos_payment_channel
    #   end
    #
    # Enforces on BOTH instance saves/updates AND dataset bulk operations
    # (update, insert, multi_insert, import, insert_conflict, replace):
    # - Exact 11 withdrawal/Payment Channel networks:
    #     TRC20, ERC20, BEP20, POLYGON, ARBITRUM, OPTIMISM, BASE, TON, AVAX, SOL, PLASMA
    #   Strictly rejects deposit-only NEAR and SUI!
    # - Exact 4 stablecoins (USDT, USDC, USD1, DAI; 2dp) strictly separate from
    #   gold-backed XAUT (6dp).
    # - Prevents confirmed deposits from regressing to confirming or reorged
    #   (or nil), reinforced with atomic SQL WHERE guards and FOR UPDATE
    #   locking on non-SQLite adapters.
    # - Immutable is_test once persisted (prevents sandbox-to-live promotion).
    module PaymosPaymentChannel
      ADDRESS_RE = /\A[\x21-\x7e]{1,256}\z/
      SAFE_COLUMN_NAME_RE = /\A[a-z_][a-z0-9_]*\z/
      SAFE_CONFLICT_ACTIONS = %w[ignore abort fail rollback].freeze
      SAFE_CONFLICT_HASH_KEYS = %i[target constraint conflict_action update update_where].freeze

      def self.apply(model, opts = Sequel::OPTS)
        model.plugin :dirty
        model.unrestrict_primary_key unless opts[:unrestrict_primary_key] == false
      end

      def self.configure(model, opts = Sequel::OPTS)
        existing = model.instance_variable_get(:@paymos_payment_channel_opts) || {}

        merged = {
          network_column: (opts.fetch(:network_column, existing[:network_column] || :network)).to_sym,
          asset_column: opts.key?(:asset_column) ? opts[:asset_column]&.to_sym : existing[:asset_column],
          deposit_status_column: opts.key?(:deposit_status_column) ? opts[:deposit_status_column]&.to_sym : existing[:deposit_status_column],
          is_test_column: (opts.fetch(:is_test_column, existing[:is_test_column] || :is_test)).to_sym,
          address_column: (opts.fetch(:address_column, existing[:address_column] || :address)).to_sym,
          channel_id_column: (opts.fetch(:channel_id_column, existing[:channel_id_column] || :channel_id)).to_sym,
          project_id_column: (opts.fetch(:project_id_column, existing[:project_id_column] || :project_id)).to_sym,
          external_id_column: (opts.fetch(:external_id_column, existing[:external_id_column] || :external_id)).to_sym,
          is_blocked_column: (opts.fetch(:is_blocked_column, existing[:is_blocked_column] || :is_blocked)).to_sym
        }.freeze
        model.instance_variable_set(:@paymos_payment_channel_opts, merged)
      end

      module Helpers
        module_function

        def plain_column_name(raw)
          return nil if raw.is_a?(Sequel::LiteralString)
          return raw.to_s if raw.is_a?(Symbol)
          return raw if raw.is_a?(String)

          nil
        end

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

        def valid_canonical_channel_network?(val)
          val.is_a?(String) && SequelPaymos::Catalog::WITHDRAWAL_NETWORK_SET.key?(val)
        end

        def valid_canonical_crypto_asset?(val)
          val.is_a?(String) && SequelPaymos::Catalog::CRYPTO_INVOICE_DECIMALS.key?(val)
        end

        def valid_address?(val)
          val.is_a?(String) &&
            ADDRESS_RE.match?(val) &&
            !SequelPaymos::Redactor.contains_control_char?(val) &&
            !SequelPaymos::Redactor.contains_lone_surrogate?(val)
        end

        def normalize_and_dedupe_hash!(raw_hash, error_class:)
          unless raw_hash.is_a?(Hash)
            raise error_class, "Attributes must be provided as a Hash."
          end

          normalized = {}
          raw_hash.each do |raw_key, val|
            sym = normalize_column_key(raw_key)
            if sym.nil?
              raise error_class, "Disallowed or non-canonical column key on PaymosPaymentChannel."
            end
            if normalized.key?(sym)
              raise error_class, "Duplicate normalized column key #{sym} on PaymosPaymentChannel."
            end

            normalized[sym] = val
          end
          normalized
        end
      end

      module ClassMethods
        Plugins.inherited_instance_variables(self, :@paymos_payment_channel_opts => :dup)

        Plugins.def_dataset_methods(
          self,
          %i[
            stablecoin_channels
            gold_backed_channels
            active_channels
            blocked_channels
            live_channels
            sandbox_channels
            on_network
            for_asset
            confirmed_deposits
          ]
        )

        def paymos_payment_channel_opts
          @paymos_payment_channel_opts
        end

        def paymos_channel_has_column?(col)
          columns.include?(col)
        end

        def paymos_asset_column
          explicit = @paymos_payment_channel_opts[:asset_column]
          return explicit unless explicit.nil?

          columns.include?(:asset) ? :asset : :currency
        end

        def paymos_deposit_status_column
          explicit = @paymos_payment_channel_opts[:deposit_status_column]
          return explicit unless explicit.nil?

          columns.include?(:deposit_status) ? :deposit_status : :status
        end
      end

      module InstanceMethods
        def []=(col, val)
          if col.is_a?(Sequel::LiteralString) ||
             ((col.is_a?(Symbol) || col.is_a?(String)) && col.to_s != col.to_s.downcase)
            raise SequelPaymos::ImmutableAttributeError,
                  "Non-canonical or mixed-case column key #{col.inspect} is disallowed on PaymosPaymentChannel."
          end

          super
        end

        def stablecoin?
          SequelPaymos::Catalog.stablecoin?(paymos_asset_value)
        end

        def gold_backed?
          SequelPaymos::Catalog.gold_backed_asset?(paymos_asset_value)
        end

        def asset_category
          return :stablecoin if stablecoin?
          return :gold_backed if gold_backed?

          :unknown
        end

        def invoice_decimals
          SequelPaymos::Catalog.crypto_invoice_decimals(paymos_asset_value)
        end

        def deposit_confirmed?
          col = model.paymos_deposit_status_column
          model.paymos_channel_has_column?(col) && self[col] == "confirmed"
        end

        def can_transition_deposit_status_to?(new_status)
          col = model.paymos_deposit_status_column
          return false unless model.paymos_channel_has_column?(col)

          SequelPaymos::Catalog.can_transition_deposit_status?(self[col], new_status)
        end

        def sandbox?
          col = model.paymos_payment_channel_opts[:is_test_column]
          model.paymos_channel_has_column?(col) ? Helpers.coerce_db_bool(self[col]) == true : false
        end

        def live?
          !sandbox?
        end

        def validate
          super
          check_instance_keys_canonical!(add_errors: true)

          opts = model.paymos_payment_channel_opts
          net_col = opts[:network_column]
          asset_col = model.paymos_asset_column
          dep_col = model.paymos_deposit_status_column
          is_test_col = opts[:is_test_column]
          addr_col = opts[:address_column]
          ch_id_col = opts[:channel_id_column]
          prj_id_col = opts[:project_id_column]
          ext_id_col = opts[:external_id_column]

          if model.paymos_channel_has_column?(net_col)
            net = self[net_col]
            unless Helpers.valid_canonical_channel_network?(net)
              msg = if SequelPaymos::Catalog.deposit_only_network?(net)
                      "network #{net} is deposit-only (NEAR and SUI do not support Payment Channels or withdrawals)"
                    else
                      "must be one of the 11 canonical Paymos Payment Channel networks (#{SequelPaymos::Catalog::PAYMENT_CHANNEL_NETWORKS.join(', ')})"
                    end
              errors.add(net_col, msg)
            end
          end

          if model.paymos_channel_has_column?(asset_col)
            asset = self[asset_col]
            unless Helpers.valid_canonical_crypto_asset?(asset)
              errors.add(
                asset_col,
                "must be one of 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT"
              )
            end
          end

          if model.paymos_channel_has_column?(addr_col) && !self[addr_col].nil?
            unless Helpers.valid_address?(self[addr_col])
              errors.add(addr_col, "must be a non-empty printable ASCII blockchain address without whitespace or controls")
            end
          end

          { ch_id_col => "channel ID", prj_id_col => "project ID", ext_id_col => "external ID" }.each do |col, label|
            next unless model.paymos_channel_has_column?(col) && !self[col].nil?

            begin
              SequelPaymos::Catalog.validate_resource_id(self[col], label: label)
            rescue SequelPaymos::ValidationError => e
              errors.add(col, e.message)
            end
          end

          if model.paymos_channel_has_column?(dep_col)
            dep_val = self[dep_col]
            if !dep_val.nil? && !SequelPaymos::Catalog.deposit_status?(dep_val)
              errors.add(dep_col, "must be one of confirming, confirmed, or reorged")
            end
          end

          if model.paymos_channel_has_column?(is_test_col) && !self[is_test_col].nil?
            if Helpers.coerce_strict_bool(self[is_test_col]) == :invalid
              errors.add(is_test_col, "must be a boolean (true or false)")
            end
          end

          return if new?

          if model.paymos_channel_has_column?(is_test_col) && column_changed?(is_test_col)
            prev_bool = Helpers.coerce_db_bool(initial_value(is_test_col))
            curr_bool = Helpers.coerce_db_bool(self[is_test_col])
            if prev_bool != curr_bool
              errors.add(is_test_col, "is immutable once persisted")
            end
          end

          if model.paymos_channel_has_column?(dep_col) && column_changed?(dep_col)
            prev_dep = initial_value(dep_col)
            curr_dep = self[dep_col]
            unless SequelPaymos::Catalog.can_transition_deposit_status?(prev_dep, curr_dep)
              errors.add(
                dep_col,
                "cannot regress deposit status from #{prev_dep.inspect} to #{curr_dep.inspect}"
              )
            end
          end
        end

        def before_create
          now = Time.now.utc
          self[:created_at] = now if model.paymos_channel_has_column?(:created_at) && self[:created_at].nil?
          self[:updated_at] = now if model.paymos_channel_has_column?(:updated_at) && self[:updated_at].nil?
          enforce_paymos_channel_invariants!(creating: true)
          super
        end

        def before_update
          if model.paymos_channel_has_column?(:updated_at) && !column_changed?(:updated_at)
            self[:updated_at] = Time.now.utc
          end
          enforce_paymos_channel_invariants!(creating: false)
          super
        end

        private

        def paymos_asset_value
          self[model.paymos_asset_column]
        end

        def check_instance_keys_canonical!(add_errors:)
          values.each_key do |k|
            next if Helpers.canonical_instance_key?(k)

            if add_errors
              errors.add(:base, "contains disallowed or mixed-case column key #{k.inspect}")
            else
              raise SequelPaymos::ImmutableAttributeError,
                    "Disallowed or mixed-case column key #{k.inspect} on PaymosPaymentChannel."
            end
          end
        end

        def enforce_paymos_channel_invariants!(creating:)
          check_instance_keys_canonical!(add_errors: false)

          opts = model.paymos_payment_channel_opts
          net_col = opts[:network_column]
          asset_col = model.paymos_asset_column
          dep_col = model.paymos_deposit_status_column
          is_test_col = opts[:is_test_column]
          addr_col = opts[:address_column]
          ch_id_col = opts[:channel_id_column]
          prj_id_col = opts[:project_id_column]
          ext_id_col = opts[:external_id_column]

          if model.paymos_channel_has_column?(net_col)
            net = self[net_col]
            unless Helpers.valid_canonical_channel_network?(net)
              if SequelPaymos::Catalog.deposit_only_network?(net)
                raise SequelPaymos::ValidationError,
                      "Network #{net} is deposit-only; Payment Channels support only the 11 withdrawal networks."
              end
              raise SequelPaymos::ValidationError,
                    "Unsupported Payment Channel network: #{SequelPaymos::Redactor.sanitize_for_display(net.to_s)}"
            end
          end

          if model.paymos_channel_has_column?(asset_col)
            asset = self[asset_col]
            unless Helpers.valid_canonical_crypto_asset?(asset)
              raise SequelPaymos::ValidationError,
                    "Unsupported Payment Channel asset: expected one of 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT."
            end
          end

          if model.paymos_channel_has_column?(addr_col) && !self[addr_col].nil?
            unless Helpers.valid_address?(self[addr_col])
              raise SequelPaymos::ValidationError,
                    "Payment Channel address must be non-empty printable ASCII without whitespace or controls."
            end
          end

          { ch_id_col => "channel ID", prj_id_col => "project ID", ext_id_col => "external ID" }.each do |col, label|
            next unless model.paymos_channel_has_column?(col) && !self[col].nil?

            SequelPaymos::Catalog.validate_resource_id(self[col], label: label)
          end

          if model.paymos_channel_has_column?(dep_col)
            dep_val = self[dep_col]
            if !dep_val.nil? && !SequelPaymos::Catalog.deposit_status?(dep_val)
              raise SequelPaymos::ValidationError,
                    "Invalid Payment Channel deposit status: #{SequelPaymos::Redactor.sanitize_for_display(dep_val.to_s)}"
            end
          end

          if model.paymos_channel_has_column?(is_test_col) && !self[is_test_col].nil?
            if Helpers.coerce_strict_bool(self[is_test_col]) == :invalid
              raise SequelPaymos::ValidationError, "is_test must be a boolean (true or false)."
            end
          end

          return if creating

          if model.paymos_channel_has_column?(is_test_col) && column_changed?(is_test_col)
            prev_bool = Helpers.coerce_db_bool(initial_value(is_test_col))
            curr_bool = Helpers.coerce_db_bool(self[is_test_col])
            if prev_bool != curr_bool
              raise SequelPaymos::ImmutableAttributeError.new(
                "Cannot mutate immutable #{is_test_col} flag on persisted Paymos Payment Channel.",
                columns: [is_test_col]
              )
            end
          end

          if model.paymos_channel_has_column?(dep_col) && column_changed?(dep_col)
            prev_dep = initial_value(dep_col)
            curr_dep = self[dep_col]
            unless SequelPaymos::Catalog.can_transition_deposit_status?(prev_dep, curr_dep)
              raise SequelPaymos::InvalidStateTransitionError.new(
                "Monotonic deposit status violation: cannot transition from #{prev_dep.inspect} to #{curr_dep.inspect}.",
                from_status: prev_dep,
                to_status: curr_dep
              )
            end
          end
        end
      end

      module DatasetMethods
        def stablecoin_channels
          where(model.paymos_asset_column => SequelPaymos::Catalog::STABLECOINS)
        end

        def gold_backed_channels
          where(model.paymos_asset_column => SequelPaymos::Catalog::GOLD_BACKED_ASSETS)
        end

        def active_channels
          where(model.paymos_payment_channel_opts[:is_blocked_column] => false)
        end

        def blocked_channels
          where(model.paymos_payment_channel_opts[:is_blocked_column] => true)
        end

        def live_channels
          where(model.paymos_payment_channel_opts[:is_test_column] => false)
        end

        def sandbox_channels
          where(model.paymos_payment_channel_opts[:is_test_column] => true)
        end

        def on_network(network)
          unless Helpers.valid_canonical_channel_network?(network)
            raise SequelPaymos::ValidationError, "Unsupported Payment Channel network."
          end

          where(model.paymos_payment_channel_opts[:network_column] => network)
        end

        def for_asset(asset)
          unless Helpers.valid_canonical_crypto_asset?(asset)
            raise SequelPaymos::ValidationError, "Unsupported Payment Channel asset."
          end

          where(model.paymos_asset_column => asset)
        end

        def confirmed_deposits
          where(model.paymos_deposit_status_column => "confirmed")
        end

        def insert_conflict(opts = Sequel::OPTS)
          if opts.equal?(Sequel::OPTS)
            return super
          elsif (opts.is_a?(Symbol) || opts.is_a?(String)) && !opts.is_a?(Sequel::LiteralString)
            unless SAFE_CONFLICT_ACTIONS.include?(opts.to_s.downcase)
              raise SequelPaymos::InvalidStateTransitionError,
                    "insert_conflict(#{opts.inspect}) is disallowed on PaymosPaymentChannel models because it can regress confirmed deposits."
            end
            return super
          elsif opts.is_a?(Hash)
            opts.each do |k, v|
              sym = Helpers.normalize_column_key(k)
              unless sym && SAFE_CONFLICT_HASH_KEYS.include?(sym)
                raise SequelPaymos::InvalidStateTransitionError,
                      "Unsupported insert_conflict option #{k.inspect} on PaymosPaymentChannel models."
              end
              if (sym == :update || sym == :update_where) && !v.nil?
                raise SequelPaymos::InvalidStateTransitionError,
                      "insert_conflict with :#{sym} is disallowed on PaymosPaymentChannel models because it can regress confirmed deposits."
              end
              if sym == :conflict_action && !v.nil?
                if v.is_a?(Sequel::LiteralString) || !SAFE_CONFLICT_ACTIONS.include?(v.to_s.downcase)
                  raise SequelPaymos::InvalidStateTransitionError,
                        "insert_conflict conflict_action #{v.inspect} is disallowed on PaymosPaymentChannel models."
                end
              end
            end
            return super
          end

          raise SequelPaymos::InvalidStateTransitionError,
                "Unsupported insert_conflict mode on PaymosPaymentChannel models."
        end

        def replace(*_args)
          raise SequelPaymos::InvalidStateTransitionError,
                "replace is disallowed on PaymosPaymentChannel models because it can regress confirmed deposits."
        end

        def insert(*values, &block)
          if values.length == 1 && values[0].is_a?(Hash)
            normalized = validate_paymos_channel_insert_row!(values[0])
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
            normalized = validate_paymos_channel_insert_row!(row_hash)
            return super(normalized.keys, normalized.values, &block)
          elsif values.length == 1 && values[0].is_a?(Sequel::Model)
            validate_paymos_channel_insert_row!(values[0].values)
            return super(*values, &block)
          end

          raise SequelPaymos::ValidationError,
                "Direct raw SQL or positional dataset inserts are disallowed on PaymosPaymentChannel; pass a validated attribute Hash."
        end

        def multi_insert(hashes, opts = Sequel::OPTS, &block)
          unless hashes.is_a?(Array)
            raise SequelPaymos::ValidationError, "multi_insert requires an Array of attribute Hashes."
          end

          normalized_hashes = hashes.map { |h| validate_paymos_channel_insert_row!(h) }
          super(normalized_hashes, opts, &block)
        end

        def import(columns, values, opts = Sequel::OPTS, &block)
          unless columns.is_a?(Array) && values.is_a?(Array)
            raise SequelPaymos::ValidationError, "import requires column and value Arrays on PaymosPaymentChannel."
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
            validate_paymos_channel_insert_row!(row_hash)
          end

          super(norm_cols, values, opts, &block)
        end

        def update(values = Sequel::OPTS)
          return super(values) if @opts[:paymos_guarded]

          unless values.is_a?(Hash)
            raise SequelPaymos::ImmutableAttributeError,
                  "Raw SQL dataset updates are disallowed on PaymosPaymentChannel models; pass an attribute Hash."
          end
          return super(values) if values.empty?

          opts = model.paymos_payment_channel_opts
          net_col = opts[:network_column]
          asset_col = model.paymos_asset_column
          dep_col = model.paymos_deposit_status_column
          is_test_col = opts[:is_test_column]
          addr_col = opts[:address_column]
          ch_id_col = opts[:channel_id_column]
          prj_id_col = opts[:project_id_column]
          ext_id_col = opts[:external_id_column]

          normalized = Helpers.normalize_and_dedupe_hash!(
            values,
            error_class: SequelPaymos::ImmutableAttributeError
          )

          [net_col, asset_col, dep_col, is_test_col, addr_col, ch_id_col, prj_id_col, ext_id_col].uniq.each do |col|
            next unless normalized.key?(col)

            if Helpers.sql_expression?(normalized[col])
              raise SequelPaymos::ImmutableAttributeError.new(
                "SQL expressions are not permitted when updating protected column #{col}.",
                columns: [col]
              )
            end
          end

          if normalized.key?(net_col)
            net = normalized[net_col]
            unless Helpers.valid_canonical_channel_network?(net)
              if SequelPaymos::Catalog.deposit_only_network?(net)
                raise SequelPaymos::ValidationError,
                      "Network #{net} is deposit-only; Payment Channels support only the 11 withdrawal networks."
              end
              raise SequelPaymos::ValidationError, "Unsupported Payment Channel network."
            end
          end

          if normalized.key?(asset_col)
            unless Helpers.valid_canonical_crypto_asset?(normalized[asset_col])
              raise SequelPaymos::ValidationError,
                    "Unsupported Payment Channel asset: expected one of 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT."
            end
          end

          if normalized.key?(addr_col) && !normalized[addr_col].nil?
            unless Helpers.valid_address?(normalized[addr_col])
              raise SequelPaymos::ValidationError,
                    "Payment Channel address must be non-empty printable ASCII without whitespace or controls."
            end
          end

          { ch_id_col => "channel ID", prj_id_col => "project ID", ext_id_col => "external ID" }.each do |col, label|
            next unless normalized.key?(col) && !normalized[col].nil?

            SequelPaymos::Catalog.validate_resource_id(normalized[col], label: label)
          end

          if normalized.key?(dep_col) && !normalized[dep_col].nil?
            unless SequelPaymos::Catalog.deposit_status?(normalized[dep_col])
              raise SequelPaymos::ValidationError, "Invalid Payment Channel deposit status."
            end
          end

          if normalized.key?(is_test_col)
            if Helpers.coerce_strict_bool(normalized[is_test_col]) == :invalid
              raise SequelPaymos::ValidationError, "is_test must be a boolean (true or false)."
            end
          end

          cols_to_fetch = [dep_col, is_test_col].uniq.select { |c| model.paymos_channel_has_column?(c) }
          return clone(paymos_guarded: true).update(normalized) if cols_to_fetch.empty?

          db.transaction(savepoint: :only) do
            fetch_ds = db.database_type == :sqlite ? naked : naked.for_update
            rows = fetch_ds.select(*cols_to_fetch).all
            next clone(paymos_guarded: true).update(normalized) if rows.empty?

            rows.each do |row|
              if normalized.key?(is_test_col) && model.paymos_channel_has_column?(is_test_col)
                prev_bool = Helpers.coerce_db_bool(row[is_test_col])
                next_bool = Helpers.coerce_strict_bool(normalized[is_test_col])
                if prev_bool != next_bool
                  raise SequelPaymos::ImmutableAttributeError.new(
                    "Cannot mutate immutable #{is_test_col} flag in bulk update.",
                    columns: [is_test_col]
                  )
                end
              end

              if normalized.key?(dep_col) && model.paymos_channel_has_column?(dep_col)
                prev_dep = row[dep_col]
                next_dep = normalized[dep_col]
                unless SequelPaymos::Catalog.can_transition_deposit_status?(prev_dep, next_dep)
                  raise SequelPaymos::InvalidStateTransitionError.new(
                    "Monotonic deposit status violation in bulk update: cannot transition from #{prev_dep.inspect} to #{next_dep.inspect}.",
                    from_status: prev_dep,
                    to_status: next_dep
                  )
                end
              end
            end

            target_ds = self
            if normalized.key?(dep_col) && model.paymos_channel_has_column?(dep_col)
              blocked_terminals = SequelPaymos::Catalog::TERMINAL_DEPOSIT_STATUSES - [normalized[dep_col]].compact
              target_ds = target_ds.where(
                Sequel.|({ dep_col => nil }, Sequel.~(dep_col => blocked_terminals))
              )
            end
            target_ds.clone(paymos_guarded: true).update(normalized)
          end
        end

        private

        def validate_paymos_channel_insert_row!(raw_row)
          normalized = Helpers.normalize_and_dedupe_hash!(
            raw_row,
            error_class: SequelPaymos::ImmutableAttributeError
          )

          opts = model.paymos_payment_channel_opts
          net_col = opts[:network_column]
          asset_col = model.paymos_asset_column
          dep_col = model.paymos_deposit_status_column
          is_test_col = opts[:is_test_column]
          addr_col = opts[:address_column]
          ch_id_col = opts[:channel_id_column]
          prj_id_col = opts[:project_id_column]
          ext_id_col = opts[:external_id_column]

          [net_col, asset_col, dep_col, is_test_col, addr_col, ch_id_col, prj_id_col, ext_id_col].uniq.each do |col|
            next unless normalized.key?(col)

            if Helpers.sql_expression?(normalized[col])
              raise SequelPaymos::ImmutableAttributeError.new(
                "SQL expressions are not permitted when inserting protected column #{col}.",
                columns: [col]
              )
            end
          end

          if normalized.key?(net_col) && !normalized[net_col].nil?
            net = normalized[net_col]
            unless Helpers.valid_canonical_channel_network?(net)
              if SequelPaymos::Catalog.deposit_only_network?(net)
                raise SequelPaymos::ValidationError,
                      "Network #{net} is deposit-only; Payment Channels support only the 11 withdrawal networks."
              end
              raise SequelPaymos::ValidationError, "Unsupported Payment Channel network on insert."
            end
          end

          if normalized.key?(asset_col) && !normalized[asset_col].nil?
            unless Helpers.valid_canonical_crypto_asset?(normalized[asset_col])
              raise SequelPaymos::ValidationError,
                    "Unsupported Payment Channel asset: expected one of 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT."
            end
          end

          if normalized.key?(addr_col) && !normalized[addr_col].nil?
            unless Helpers.valid_address?(normalized[addr_col])
              raise SequelPaymos::ValidationError,
                    "Payment Channel address must be non-empty printable ASCII without whitespace or controls."
            end
          end

          { ch_id_col => "channel ID", prj_id_col => "project ID", ext_id_col => "external ID" }.each do |col, label|
            next unless normalized.key?(col) && !normalized[col].nil?

            SequelPaymos::Catalog.validate_resource_id(normalized[col], label: label)
          end

          if normalized.key?(dep_col) && !normalized[dep_col].nil?
            unless SequelPaymos::Catalog.deposit_status?(normalized[dep_col])
              raise SequelPaymos::ValidationError, "Invalid Payment Channel deposit status on insert."
            end
          end

          if normalized.key?(is_test_col) && !normalized[is_test_col].nil?
            if Helpers.coerce_strict_bool(normalized[is_test_col]) == :invalid
              raise SequelPaymos::ValidationError, "is_test must be a boolean (true or false)."
            end
          end

          normalized
        end
      end
    end
  end
end
