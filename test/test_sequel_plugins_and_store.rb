# frozen_string_literal: true

require_relative "test_helper"

class TestSequelPluginsAndStore < Minitest::Test
  include SequelPaymosTestHelper

  def build_invoice_model(db)
    Class.new(Sequel::Model(db[:paymos_invoices])) do
      plugin :optimistic_locking, lock_column: :lock_version
      plugin :paymos_invoice_state
    end
  end

  def build_channel_model(db)
    Class.new(Sequel::Model(db[:paymos_payment_channels])) do
      plugin :paymos_payment_channel
    end
  end

  def test_migration_create_drop_and_sql_check_constraints
    db = Sequel.sqlite
    names = SequelPaymos::Migration.create_tables(db, table_prefix: "billing_")
    assert_equal :billing_paymos_webhook_events, names[:webhook_events]
    assert_equal :billing_paymos_invoices, names[:invoices]
    assert_equal :billing_paymos_payment_channels, names[:payment_channels]
    assert db.table_exists?(:billing_paymos_webhook_events)
    assert db.table_exists?(:billing_paymos_invoices)
    assert db.table_exists?(:billing_paymos_payment_channels)

    # SQL CHECK constraint rejects deposit-only NEAR even on raw SQL insert!
    assert_raises(Sequel::CheckConstraintViolation) do
      db[:billing_paymos_payment_channels].insert(
        channel_id: "pch_raw_1",
        project_id: "prj_1",
        external_id: "ext_1",
        network: "NEAR",
        asset: "USDT",
        address: "alice.near",
        is_blocked: false,
        is_test: false,
        lock_version: 0,
        created_at: Time.now.utc,
        updated_at: Time.now.utc
      )
    end

    # SQL CHECK constraint rejects invalid invoice status on raw SQL insert!
    assert_raises(Sequel::CheckConstraintViolation) do
      db[:billing_paymos_invoices].insert(
        invoice_id: "inv_raw_1",
        external_order_id: "ord_1",
        status: "bogus_status",
        amount_decimal: "10.00",
        currency: "USD",
        is_test: false,
        lock_version: 0,
        created_at: Time.now.utc,
        updated_at: Time.now.utc
      )
    end

    # [M-6] Non-String table_prefix / schema raise ValidationError (never NoMethodError)
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Migration.validate_table_prefix(123) }
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Migration.validate_schema_name(123) }
    assert_raises(SequelPaymos::ValidationError) { SequelPaymos::Migration.validate_table_prefix(Sequel.lit("a")) }

    SequelPaymos::Migration.drop_tables(db, table_prefix: "billing_")
    refute db.table_exists?(:billing_paymos_invoices)
    refute db.table_exists?(:billing_paymos_payment_channels)
    refute db.table_exists?(:billing_paymos_webhook_events)
  end

  def test_invoice_state_plugin_monotonic_transitions_and_bulk_update_protection
    db = fresh_sqlite_db
    invoice_cls = build_invoice_model(db)

    inv = invoice_cls.create(
      invoice_id: "inv_orders_live_1",
      project_id: "prj_1",
      external_order_id: "ord-100",
      status: "awaiting_client",
      amount_decimal: "25.50",
      currency: "USD",
      payment_url: "https://checkout.paymos.io/invoice/inv_orders_live_1",
      is_test: false
    )
    assert inv.open?
    assert inv.live?
    refute inv.terminal?
    assert_equal 0, inv.lock_version

    # Valid forward progression
    inv.update(status: "awaiting_payment")
    assert_equal 1, inv.lock_version
    inv.update(status: "confirming")
    assert_equal 2, inv.lock_version

    # Backward open regression blocked on instance update, save(validate: false), and dataset bulk update
    assert_raises(Sequel::ValidationFailed) { inv.update(status: "awaiting_payment") }
    inv.refresh
    inv.status = "awaiting_payment"
    assert_raises(SequelPaymos::InvalidStateTransitionError) { inv.save(validate: false) }
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      invoice_cls.where(invoice_id: "inv_orders_live_1").update(status: "awaiting_payment")
    end

    # Advance to terminal status "paid"
    inv.refresh
    inv.update(status: "paid")
    assert inv.terminal?
    assert inv.settled?
    assert_equal 3, inv.lock_version

    # Verify ALL 5 terminal statuses block regression on BOTH save/update AND dataset bulk update!
    SequelPaymos::Catalog::TERMINAL_INVOICE_STATUSES.each_with_index do |term_status, idx|
      tid = "inv_term_#{idx}"
      rec = invoice_cls.create(
        invoice_id: tid,
        external_order_id: "ord-term-#{idx}",
        status: term_status,
        amount_decimal: "10.00",
        currency: "USDT",
        is_test: true
      )
      assert rec.terminal?

      # Instance update blocked
      assert_raises(Sequel::ValidationFailed) { rec.update(status: "confirming") }
      # save(validate: false) blocked
      rec.refresh
      rec.status = "confirming"
      assert_raises(SequelPaymos::InvalidStateTransitionError) { rec.save(validate: false) }
      # Dataset bulk update blocked!
      assert_raises(SequelPaymos::InvalidStateTransitionError) do
        invoice_cls.where(invoice_id: tid).update(status: "awaiting_payment")
      end
      assert_equal term_status, invoice_cls[tid].status
    end

    # Mixed bulk update where 1 row is terminal aborts entire update (0 rows modified)
    open_inv = invoice_cls.create(
      invoice_id: "inv_open_mixed",
      external_order_id: "ord-mixed",
      status: "awaiting_client",
      amount_decimal: "15.00",
      currency: "USD",
      is_test: false
    )
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      invoice_cls.where(invoice_id: %w[inv_open_mixed inv_orders_live_1]).update(status: "awaiting_payment")
    end
    assert_equal "awaiting_client", open_inv.refresh.status
    assert_equal "paid", inv.refresh.status
  end

  def test_invoice_immutable_is_test_terminal_financial_fields_and_optimistic_locking
    db = fresh_sqlite_db
    invoice_cls = build_invoice_model(db)

    sandbox_inv = invoice_cls.create(
      invoice_id: "inv_sbx_1",
      project_id: "prj_sbx",
      external_order_id: "ord-sbx-1",
      status: "awaiting_payment",
      amount_decimal: "100.00",
      currency: "USDC",
      payment_url: "https://pay.paymos.io/i/inv_sbx_1",
      is_test: true
    )
    assert sandbox_inv.sandbox?

    # Sandbox-to-live promotion blocked on instance update, save(validate: false), and bulk update!
    assert_raises(Sequel::ValidationFailed) { sandbox_inv.update(is_test: false) }
    sandbox_inv.refresh
    sandbox_inv.is_test = false
    assert_raises(SequelPaymos::ImmutableAttributeError) { sandbox_inv.save(validate: false) }
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      invoice_cls.where(invoice_id: "inv_sbx_1").update(is_test: false)
    end
    assert_equal true, invoice_cls["inv_sbx_1"].is_test

    # Optimistic locking compatibility: stale lock_version raises Sequel::NoExistingObject
    copy_a = invoice_cls["inv_sbx_1"]
    copy_b = invoice_cls["inv_sbx_1"]
    copy_a.update(status: "expired")
    assert_equal 1, copy_a.lock_version
    assert_raises(Sequel::NoExistingObject) { copy_b.update(status: "cancelled") }

    # Once terminal ("expired"), financial/payment columns are immutable on BOTH save and bulk update
    expired_inv = invoice_cls["inv_sbx_1"]
    assert_raises(Sequel::ValidationFailed) { expired_inv.update(amount_decimal: "1.00") }
    expired_inv.refresh
    expired_inv.amount_decimal = "1.00"
    assert_raises(SequelPaymos::ImmutableAttributeError) { expired_inv.save(validate: false) }
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      invoice_cls.where(invoice_id: "inv_sbx_1").update(amount_decimal: "1.00")
    end
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      invoice_cls.where(invoice_id: "inv_sbx_1").update(currency: "USDT")
    end
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      invoice_cls.where(invoice_id: "inv_sbx_1").update(payment_url: "https://checkout.paymos.io/invoice/inv_sbx_1")
    end

    # Operational metadata (paid_late_at, last_event_id) CAN still be recorded on terminal invoice
    expired_inv.refresh
    expired_inv.update(paid_late_at: Time.now.utc, last_event_id: "evt_paid_late_1")
    assert_equal "evt_paid_late_1", expired_inv.refresh.last_event_id
    assert_equal 2, expired_inv.lock_version

    # insert_conflict with :update or :replace and #replace are disallowed ([C-2])
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      invoice_cls.dataset.insert_conflict(target: :invoice_id, update: { status: "awaiting_client" })
    end
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      invoice_cls.dataset.insert_conflict(:replace)
    end
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      invoice_cls.dataset.insert_conflict("replace")
    end
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      invoice_cls.dataset.insert_conflict(conflict_action: :replace)
    end
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      invoice_cls.dataset.replace(invoice_id: "inv_sbx_1", status: "awaiting_client")
    end

    # [C-1] LiteralString, mixed-case, and duplicate normalized keys are blocked on update & instance
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      invoice_cls.where(invoice_id: "inv_sbx_1").update(Sequel.lit("status ") => "awaiting_client")
    end
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      invoice_cls.where(invoice_id: "inv_sbx_1").update(STATUS: "awaiting_client")
    end
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      invoice_cls.where(invoice_id: "inv_sbx_1").update(IS_TEST: false)
    end
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      invoice_cls.where(invoice_id: "inv_sbx_1").update(status: Sequel.lit("'awaiting_client'"), "status" => "expired")
    end
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      expired_inv[:STATUS] = "awaiting_client"
    end

    # [C-2] insert / multi_insert / import enforce static invariants
    assert_raises(SequelPaymos::ValidationError) do
      invoice_cls.dataset.multi_insert([{
        invoice_id: "inv_bad_cur", external_order_id: "ord_1", status: "awaiting_client",
        amount_decimal: "10.00", currency: "usd", is_test: false,
        lock_version: 0, created_at: Time.now.utc, updated_at: Time.now.utc
      }])
    end
    assert_raises(SequelPaymos::ValidationError) do
      invoice_cls.dataset.import(
        %i[invoice_id external_order_id status amount_decimal currency payment_url is_test lock_version created_at updated_at],
        [["inv_bad_url", "ord_2", "awaiting_client", "10.00", "USD", "https://evil.example/pay", false, 0, Time.now.utc, Time.now.utc]]
      )
    end

    # [M-4] Exact canonical uppercase currency & no financial identity mutation while becoming terminal
    assert_raises(Sequel::ValidationFailed) do
      invoice_cls.create(
        invoice_id: "inv_lower_cur", external_order_id: "ord_lc", status: "awaiting_client",
        amount_decimal: "10.00", currency: "usd", is_test: false
      )
    end
    open_fin = invoice_cls.create(
      invoice_id: "inv_fin_term", external_order_id: "ord_ft", status: "confirming",
      amount_decimal: "50.00", currency: "USD", is_test: false
    )
    assert_raises(Sequel::ValidationFailed) do
      open_fin.update(status: "paid", amount_decimal: "0.01")
    end
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      invoice_cls.where(invoice_id: "inv_fin_term").update(status: "paid", amount_decimal: "0.01")
    end
  end

  def test_payment_channel_plugin_11_networks_assets_and_confirmed_deposit_protection
    db = fresh_sqlite_db
    channel_cls = build_channel_model(db)

    # All 11 withdrawal/Payment Channel networks accepted
    SequelPaymos::Catalog::PAYMENT_CHANNEL_NETWORKS.each_with_index do |net, idx|
      asset = idx == 0 ? "XAUT" : SequelPaymos::Catalog::STABLECOINS[idx % 4]
      ch = channel_cls.create(
        channel_id: "pch_#{idx}",
        project_id: "prj_1",
        external_id: "ext_#{idx}",
        network: net,
        asset: asset,
        address: "addr_#{net}_#{idx}",
        deposit_status: "confirming",
        is_test: false
      )
      if asset == "XAUT"
        assert ch.gold_backed?
        refute ch.stablecoin?
        assert_equal :gold_backed, ch.asset_category
        assert_equal 6, ch.invoice_decimals
      else
        assert ch.stablecoin?
        refute ch.gold_backed?
        assert_equal :stablecoin, ch.asset_category
        assert_equal 2, ch.invoice_decimals
      end
    end

    assert_equal 1, channel_cls.gold_backed_channels.count
    assert_equal 10, channel_cls.stablecoin_channels.count

    # Strictly reject deposit-only NEAR and SUI on create AND bulk update!
    %w[NEAR SUI].each do |dep_only|
      err = assert_raises(Sequel::ValidationFailed) do
        channel_cls.create(
          channel_id: "pch_bad_#{dep_only}",
          project_id: "prj_1",
          external_id: "ext_bad_#{dep_only}",
          network: dep_only,
          asset: "USDT",
          address: "addr_1",
          is_test: false
        )
      end
      assert_includes err.message, "deposit-only"

      assert_raises(SequelPaymos::ValidationError) do
        channel_cls.where(channel_id: "pch_1").update(network: dep_only)
      end
    end

    # Strictly reject fiat currency (USD) as Payment Channel asset
    assert_raises(Sequel::ValidationFailed) do
      channel_cls.create(
        channel_id: "pch_fiat",
        project_id: "prj_1",
        external_id: "ext_fiat",
        network: "TON",
        asset: "USD",
        address: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
        is_test: false
      )
    end

    # Advance deposit_status confirming -> confirmed, then verify regression to confirming/reorged is blocked!
    ch = channel_cls["pch_1"]
    ch.update(deposit_status: "confirmed")
    assert ch.deposit_confirmed?

    %w[confirming reorged].each do |bad_dep|
      assert_raises(Sequel::ValidationFailed) { ch.update(deposit_status: bad_dep) }
      ch.refresh
      ch.deposit_status = bad_dep
      assert_raises(SequelPaymos::InvalidStateTransitionError) { ch.save(validate: false) }
      assert_raises(SequelPaymos::InvalidStateTransitionError) do
        channel_cls.where(channel_id: "pch_1").update(deposit_status: bad_dep)
      end
    end
    assert_equal "confirmed", channel_cls["pch_1"].deposit_status

    # Immutable is_test & [C-1]/[C-2]/[M-3] hardening on Payment Channel
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      channel_cls.where(channel_id: "pch_1").update(is_test: true)
    end
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      channel_cls.where(channel_id: "pch_1").update(DEPOSIT_STATUS: "reorged")
    end
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      channel_cls.where(channel_id: "pch_1").update(Sequel.lit("network ") => "NEAR")
    end
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      channel_cls.dataset.insert_conflict(:replace)
    end
    assert_raises(SequelPaymos::InvalidStateTransitionError) do
      channel_cls.dataset.replace(channel_id: "pch_1", network: "TON")
    end
    assert_raises(SequelPaymos::ValidationError) do
      channel_cls.dataset.multi_insert([{
        channel_id: "pch_near_bulk", project_id: "prj_1", external_id: "ext_near",
        network: "NEAR", asset: "USDT", address: "alice.near", is_test: false,
        lock_version: 0, created_at: Time.now.utc, updated_at: Time.now.utc
      }])
    end
    assert_raises(SequelPaymos::ValidationError) do
      channel_cls.where(channel_id: "pch_1").update(external_id: "pk_bad_prefix")
    end
    assert_raises(SequelPaymos::ImmutableAttributeError) do
      channel_cls.where(channel_id: "pch_1").update(project_id: Sequel.lit("'p'"))
    end

    # [L-2] Sandbox and live channels with identical (project_id, external_id) coexist cleanly
    live_ch = channel_cls.create(
      channel_id: "pch_coexist_live", project_id: "prj_co", external_id: "cust_shared",
      network: "TON", asset: "USDT", address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
      is_test: false
    )
    sbx_ch = channel_cls.create(
      channel_id: "pch_coexist_sbx", project_id: "prj_co", external_id: "cust_shared",
      network: "TON", asset: "USDT", address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
      is_test: true
    )
    assert live_ch.live?
    assert sbx_ch.sandbox?
  end

  def test_webhook_store_leases_ownership_rollback_and_savepoint_isolation
    db = fresh_sqlite_db
    invoice_cls = build_invoice_model(db)
    store = SequelPaymos::WebhookStore.new(db)
    secret = "whsec_store_test_secret"
    ts = 1_700_000_000

    invoice_cls.create(
      invoice_id: "inv_wh_1",
      external_order_id: "ord-wh-1",
      status: "awaiting_payment",
      amount_decimal: "50.00",
      currency: "USDT",
      is_test: false
    )

    body = JSON.generate(
      event_id: "evt_wh_paid_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: ts,
      data: { invoice_id: "inv_wh_1", status: "paid" }
    )
    sig = SequelPaymos::WebhookVerifier.build_signature_header(secret: secret, timestamp: ts, raw_body: body)
    headers = { "Content-Type" => "application/json", "X-Webhook-Signature" => sig }

    # 1. Handler raises -> handler DB changes roll back AND 128-bit lease is released
    assert_raises(RuntimeError) do
      store.process_verified_webhook(headers: headers, raw_body: body, secret: secret, now_unix: ts) do |event|
        invoice_cls[event.data["invoice_id"]].update(status: "paid")
        raise "simulated downstream failure"
      end
    end
    assert_equal "awaiting_payment", invoice_cls["inv_wh_1"].status
    assert_equal 0, db[:paymos_webhook_events].where(event_id: "evt_wh_paid_1").count

    # 2. Handler returns false -> handler DB changes roll back AND 128-bit lease is released
    fail_res = store.process_verified_webhook(headers: headers, raw_body: body, secret: secret, now_unix: ts) do |event|
      invoice_cls[event.data["invoice_id"]].update(status: "confirming")
      false
    end
    assert fail_res.failed?
    assert_equal "awaiting_payment", invoice_cls["inv_wh_1"].status
    assert_equal 0, db[:paymos_webhook_events].where(event_id: "evt_wh_paid_1").count

    # 3. Retry succeeds cleanly and deduplicates subsequent deliveries
    calls = 0
    ok_res = store.process_verified_webhook(headers: headers, raw_body: body, secret: secret, now_unix: ts) do |event|
      calls += 1
      invoice_cls[event.data["invoice_id"]].update(status: "paid", last_event_id: event.event_id)
      :ok
    end
    assert ok_res.processed?
    assert_equal :ok, ok_res.result
    assert_equal 1, calls
    assert_equal "paid", invoice_cls["inv_wh_1"].status

    # Duplicate delivery skips handler
    dup_res = store.process_verified_webhook(headers: headers, raw_body: body, secret: secret, now_unix: ts) do |_event|
      calls += 1
      :should_not_run
    end
    assert dup_res.duplicate?
    assert_equal :already_processed, dup_res.reason
    assert_equal 1, calls

    # 4. Ownership token verification: wrong token cannot release or mark another worker's lease
    hash_a = Digest::SHA256.hexdigest("payload-a")
    hash_b = Digest::SHA256.hexdigest("payload-b")
    lease = store.acquire_lease(event_id: "evt_owner_1", payload_sha256: hash_a, event_type: "invoice.confirming")
    assert lease.acquired?
    assert_match(/\A[0-9a-f]{32}\z/, lease.owner_token)

    wrong_token = "0" * 32
    refute store.release_lease("evt_owner_1", wrong_token)
    refute store.mark_processed("evt_owner_1", wrong_token)

    # Duplicate acquire with mismatched hash reports payload_mismatch
    dup_lease = store.acquire_lease(event_id: "evt_owner_1", payload_sha256: hash_b, event_type: "invoice.confirming")
    refute dup_lease.acquired?
    assert dup_lease.payload_mismatch?
    assert_equal :in_progress, dup_lease.reason

    # Owner marks processed -> subsequent release_lease cannot delete processed event!
    assert store.mark_processed("evt_owner_1", lease.owner_token)
    refute store.release_lease("evt_owner_1", lease.owner_token)

    # 5. Savepoint isolation: failing webhook handler inside an OUTER transaction NEVER corrupts outer writes!
    outer_inv = invoice_cls.create(
      invoice_id: "inv_outer_1",
      external_order_id: "ord-outer-1",
      status: "awaiting_client",
      amount_decimal: "20.00",
      currency: "USD",
      is_test: false
    )
    body2 = JSON.generate(
      event_id: "evt_outer_fail",
      event_type: "invoice.confirming",
      version: 1,
      occurred_at: ts,
      data: { invoice_id: "inv_outer_1" }
    )
    sig2 = SequelPaymos::WebhookVerifier.build_signature_header(secret: secret, timestamp: ts, raw_body: body2)

    db.transaction do
      outer_inv.update(status: "awaiting_payment")
      begin
        store.process_verified_webhook(
          headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => sig2 },
          raw_body: body2,
          secret: secret,
          now_unix: ts
        ) do |_ev|
          outer_inv.refresh.update(status: "confirming")
          raise "boom inside handler savepoint"
        end
      rescue RuntimeError
        # Caught by outer caller; outer transaction must remain healthy!
      end
      # Outer transaction continues cleanly and commits awaiting_payment (NOT confirming!)
      outer_inv.refresh.update(last_event_id: "evt_outer_survived")
    end

    reloaded = invoice_cls["inv_outer_1"]
    assert_equal "awaiting_payment", reloaded.status
    assert_equal "evt_outer_survived", reloaded.last_event_id
    assert_equal 0, db[:paymos_webhook_events].where(event_id: "evt_outer_fail").count

    # 6. [H-5] Explicit Sequel::Rollback inside handler releases lease (zero lease leak!)
    body3 = JSON.generate(
      event_id: "evt_rb_1", event_type: "invoice.confirming", version: 1,
      occurred_at: ts, data: { invoice_id: "inv_outer_1" }
    )
    sig3 = SequelPaymos::WebhookVerifier.build_signature_header(secret: secret, timestamp: ts, raw_body: body3)
    rb_res = store.process_verified_webhook(
      headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => sig3 },
      raw_body: body3, secret: secret, now_unix: ts
    ) do |_ev|
      raise Sequel::Rollback
    end
    assert rb_res.failed?
    assert_equal :handler_rolled_back, rb_res.reason
    assert_equal 0, db[:paymos_webhook_events].where(event_id: "evt_rb_1").count

    # 7. [H-4] SQLi via Sequel::SQL::QualifiedIdentifier rejected on WebhookStore
    assert_raises(SequelPaymos::ConfigurationError) do
      SequelPaymos::WebhookStore.new(db, table_name: Sequel.qualify(Sequel.lit("main; DROP TABLE paymos_invoices--"), :paymos_webhook_events))
    end
    assert_raises(SequelPaymos::ConfigurationError) do
      SequelPaymos::WebhookStore.new(db, table_name: Sequel.qualify(:main, Sequel.lit("paymos_webhook_events; --")))
    end
    valid_qual_store = SequelPaymos::WebhookStore.new(db, table_name: Sequel.qualify(:main, :paymos_webhook_events))
    assert_equal Sequel.qualify(:main, :paymos_webhook_events), valid_qual_store.table_name

    # 8. [M-5] Non-callable clock & invalid timestamp strings rejected; ISO-8601 Time.parse works
    assert_raises(SequelPaymos::ConfigurationError) { SequelPaymos::WebhookStore.new(db, clock: "not_callable") }
    assert_raises(SequelPaymos::ValidationError) { store.prune_expired(now: "not-a-valid-date-xyz") }
    assert_kind_of Integer, store.prune_expired(now: "2020-01-01T00:00:00Z")

    # 9. [L-3] Failed claim with mismatched payload hash returns reason: :payload_mismatch
    l_fail = store.acquire_lease(event_id: "evt_fail_mm", payload_sha256: hash_a, event_type: "invoice.confirming")
    assert l_fail.acquired?
    assert store.mark_failed("evt_fail_mm", l_fail.owner_token)
    mm_res = store.acquire_lease(event_id: "evt_fail_mm", payload_sha256: hash_b, event_type: "invoice.confirming")
    refute mm_res.acquired?
    assert mm_res.payload_mismatch?
    assert_equal :payload_mismatch, mm_res.reason
  end
end
