# frozen_string_literal: true

require "sequel"

module SequelPaymos
  # Clean Sequel 5 migration generator creating and dropping the three Paymos
  # persistence tables with strict SQL CHECK constraints and indexes:
  # - paymos_webhook_events
  # - paymos_invoices
  # - paymos_payment_channels
  module Migration
    TABLE_PREFIX_RE = /\A[a-z][a-z0-9_]{0,31}\z/
    SCHEMA_NAME_RE = /\A[a-zA-Z_][a-zA-Z0-9_]{0,62}\z/
    WEBHOOK_RECORD_STATUSES = %w[processing processed failed].freeze

    module_function

    def validate_table_prefix(prefix)
      return "" if prefix.nil?
      if !prefix.is_a?(String) || prefix.is_a?(Sequel::LiteralString)
        raise ValidationError, "table_prefix must be a plain String matching /^[a-z][a-z0-9_]{0,31}$/."
      end
      return "" if prefix.empty?

      unless TABLE_PREFIX_RE.match?(prefix)
        raise ValidationError, "table_prefix must match /^[a-z][a-z0-9_]{0,31}$/."
      end

      prefix
    end

    def validate_schema_name(schema)
      return nil if schema.nil?
      if !schema.is_a?(String) || schema.is_a?(Sequel::LiteralString)
        raise ValidationError, "schema must be a plain String matching /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/."
      end
      return nil if schema.empty?

      unless SCHEMA_NAME_RE.match?(schema)
        raise ValidationError, "schema must match /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/."
      end

      schema
    end

    def table_names(table_prefix: nil, schema: nil)
      prefix = validate_table_prefix(table_prefix)
      clean_schema = validate_schema_name(schema)

      qualify = lambda do |base|
        sym = :"#{prefix}#{base}"
        clean_schema ? Sequel.qualify(clean_schema.to_sym, sym) : sym
      end

      {
        webhook_events: qualify.call("paymos_webhook_events"),
        invoices: qualify.call("paymos_invoices"),
        payment_channels: qualify.call("paymos_payment_channels"),
        prefix: prefix
      }.freeze
    end

    def create_tables(db, table_prefix: nil, schema: nil)
      unless db.respond_to?(:create_table)
        raise ConfigurationError, "A valid Sequel::Database instance is required."
      end

      names = table_names(table_prefix: table_prefix, schema: schema)
      prefix = names[:prefix]

      db.create_table(names[:webhook_events]) do
        String :event_id, size: 256, primary_key: true, null: false
        String :event_type, size: 256, null: false
        String :payload_sha256, size: 64, fixed: true, null: false
        String :status, size: 16, null: false, default: "processing"
        String :owner_token, size: 32, fixed: true, null: false
        DateTime :received_at, null: false
        DateTime :processed_at, null: true
        DateTime :expires_at, null: false

        check { Sequel.function(:length, :event_id) > 0 }
        check { Sequel.function(:length, :event_type) > 0 }
        check { Sequel.function(:length, :payload_sha256) =~ 64 }
        check { Sequel.function(:length, :owner_token) =~ 32 }
        check(status: WEBHOOK_RECORD_STATUSES)

        index %i[status expires_at], name: :"idx_#{prefix}pwe_status_expires"
        index :event_type, name: :"idx_#{prefix}pwe_event_type"
        index :expires_at, name: :"idx_#{prefix}pwe_expires_at"
      end

      db.create_table(names[:invoices]) do
        String :invoice_id, size: 128, primary_key: true, null: false
        String :project_id, size: 128, null: true
        String :external_order_id, size: 128, null: false
        String :status, size: 32, null: false, default: "awaiting_client"
        String :amount_decimal, size: 64, null: false
        String :currency, size: 16, null: false
        String :payment_url, size: 256, null: true
        String :last_event_id, size: 256, null: true
        DateTime :paid_late_at, null: true
        TrueClass :is_test, null: false, default: false
        Integer :lock_version, null: false, default: 0
        DateTime :created_at, null: false
        DateTime :updated_at, null: false

        check { Sequel.function(:length, :invoice_id) > 0 }
        check { Sequel.function(:length, :external_order_id) > 0 }
        check { Sequel.function(:length, :amount_decimal) > 0 }
        check(status: Catalog::INVOICE_STATUSES)
        check(currency: Catalog::ALL_INVOICE_CURRENCIES)
        check { lock_version >= 0 }

        index :external_order_id, name: :"idx_#{prefix}pi_external_order_id"
        index :status, name: :"idx_#{prefix}pi_status"
        index :last_event_id, name: :"idx_#{prefix}pi_last_event_id"
        index :is_test, name: :"idx_#{prefix}pi_is_test"
      end

      db.create_table(names[:payment_channels]) do
        String :channel_id, size: 128, primary_key: true, null: false
        String :project_id, size: 128, null: false
        String :external_id, size: 128, null: false
        String :network, size: 32, null: false
        String :asset, size: 16, null: false
        String :address, size: 256, null: false
        String :deposit_status, size: 16, null: true
        TrueClass :is_blocked, null: false, default: false
        TrueClass :is_test, null: false, default: false
        Integer :lock_version, null: false, default: 0
        DateTime :created_at, null: false
        DateTime :updated_at, null: false

        check { Sequel.function(:length, :channel_id) > 0 }
        check { Sequel.function(:length, :project_id) > 0 }
        check { Sequel.function(:length, :external_id) > 0 }
        check { Sequel.function(:length, :address) > 0 }
        # Strictly enforces the 11 withdrawal/Payment Channel networks (rejecting NEAR & SUI).
        check(network: Catalog::PAYMENT_CHANNEL_NETWORKS)
        # Strictly enforces the 4 stablecoins (USDT/USDC/USD1/DAI) + gold-backed XAUT.
        check(asset: Catalog::CRYPTO_CURRENCIES)
        check(Sequel.|({ deposit_status: nil }, { deposit_status: Catalog::DEPOSIT_STATUSES }))
        check { lock_version >= 0 }

        index %i[project_id is_test external_id], unique: true, name: :"uq_#{prefix}ppc_project_external"
        index :address, name: :"idx_#{prefix}ppc_address"
        index %i[network asset], name: :"idx_#{prefix}ppc_network_asset"
        index :is_blocked, name: :"idx_#{prefix}ppc_is_blocked"
        index :deposit_status, name: :"idx_#{prefix}ppc_deposit_status"
      end

      names
    end

    def drop_tables(db, table_prefix: nil, schema: nil)
      unless db.respond_to?(:drop_table?)
        raise ConfigurationError, "A valid Sequel::Database instance is required."
      end

      names = table_names(table_prefix: table_prefix, schema: schema)
      db.drop_table?(names[:payment_channels])
      db.drop_table?(names[:invoices])
      db.drop_table?(names[:webhook_events])
      true
    end

    # Returns a standard Sequel::Migration object usable directly in Sequel migrators.
    def sequel_migration(table_prefix: nil, schema: nil)
      Sequel.extension :migration
      Sequel.migration do
        up do
          SequelPaymos::Migration.create_tables(self, table_prefix: table_prefix, schema: schema)
        end

        down do
          SequelPaymos::Migration.drop_tables(self, table_prefix: table_prefix, schema: schema)
        end
      end
    end
  end
end
