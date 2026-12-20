# frozen_string_literal: true

require_relative "test_helper"

class TestRedactor < Minitest::Test
  def test_linear_watermarks_25k_floods_under_100ms
    floods = {
      "osc_unterminated_25k" => "\x1b]" * 25_000,
      "osc_bel_25k" => ("\x1b]" * 25_000) + "\x07",
      "osc_st_25k" => ("\x1b]" * 25_000) + "\x1b\\",
      "dcs_st_25k" => ("\x1bP" * 25_000) + "\x1b\\",
      "sos_st_25k" => ("\x1bX" * 25_000) + "\x1b\\",
      "pm_st_25k" => ("\x1b^" * 25_000) + "\x1b\\",
      "apc_unterminated_25k" => "\x1b_" * 25_000,
      "apc_st_25k" => ("\x1b_" * 25_000) + "\x1b\\",
      "c1_osc_25k" => ("\x9d".b * 25_000) + "\x07".b,
      "c1_dcs_25k" => ("\x90".b * 25_000) + "\x9c".b,
      "mixed_osc_dcs_25k" => ("\x1b]\x1bP" * 12_500) + "\x1b\\"
    }

    floods.each do |name, input|
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      SequelPaymos::Redactor.scrub_control_chars(input)
      dt_scrub = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0
      assert_operator dt_scrub, :<, 100.0, "#{name} scrub_control_chars took #{dt_scrub.round(2)}ms"

      t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      SequelPaymos::Redactor.redact_secrets(input)
      dt_redact = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t1) * 1000.0
      assert_operator dt_redact, :<, 100.0, "#{name} redact_secrets took #{dt_redact.round(2)}ms"

      t2 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      SequelPaymos::Redactor.sanitize_for_display(input)
      dt_san = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t2) * 1000.0
      assert_operator dt_san, :<, 100.0, "#{name} sanitize_for_display took #{dt_san.round(2)}ms"
    end
  end

  def test_round3_ansi_esc2_vt100_and_5bit_selective_control_strings
    cases = [
      ["bare_esc_csi", "s\x1bk\x1b[0m_test_SECRET99", "SECRET99"],
      ["bare_esc_osc_bel", "s\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"],
      ["bare_esc_dcs_st", "s\x1bk\x1bPfoo\x1b\\_test_SECRET99", "SECRET99"],
      ["bare_esc_sos_st", "s\x1bk\x1bXfoo\x1b\\_test_SECRET99", "SECRET99"],
      ["bare_esc_pm_st", "s\x1bk\x1b^foo\x1b\\_test_SECRET99", "SECRET99"],
      ["bare_esc_apc_st", "s\x1bk\x1b_foo\x1b\\_test_SECRET99", "SECRET99"],
      ["bare_esc_underscore_st", "pk\x1b_test_SECRET99\x1b\\", "SECRET99"],
      ["vt100_7_bare_esc_csi", "s\x1b7\x1bk\x1b[0m_test_SECRET99", "SECRET99"],
      ["vt100_8_bare_esc_osc", "s\x1b8\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"],
      ["osc_plus_apc_underscore", "pk\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\", "SECRET99"],
      ["dcs_plus_apc_underscore", "pk\x1bPfoo\x1b\\\x1b_test_SECRET99\x1b\\", "SECRET99"],
      ["c1_osc_plus_apc_underscore", "pk\x9d0;hi\x9c\x1b_test_SECRET99\x1b\\".b, "SECRET99"],
      ["vt100_7_plus_apc_underscore", "pk\x1b7\x1b_test_SECRET99\x1b\\", "SECRET99"],
      # esc2VT100: v\x1b7\x1b1= and HMAC-SHA\x1b7\x1b256
      ["r2_v1_vt100_7", "v\x1b7\x1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "8f62822925c2d12a"],
      ["r2_v1_vt100_8", "v\x1b8\x1b1=0123456789abcdef0123456789abcdef", "0123456789abcdef"],
      ["r2_hmac_vt100_256", "HMAC-SHA\x1b7\x1b256 mySecretSig99", "mySecretSig99"],
      ["r2_hmac_vt100_6", "HMAC-SHA25\x1b7\x1b6 mySecretSig99", "mySecretSig99"],
      ["r2_v1_vt100_7_pct", "v%1b7%1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "8f62822925c2d12a"],
      ["r2_v1_vt100_7_json", 'v\u001b7\u001b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', "8f62822925c2d12a"],
      # 5-bit csStripSelective: heterogeneous control-string pairs
      ["r2_osc_plus_dcs", "pk_\x1b]0;hi\x07\x1bPtest_SECRET99\x1b\\", "SECRET99"],
      ["r2_osc_plus_sos", "pk_\x1b]0;hi\x07\x1bXtest_SECRET99\x1b\\", "SECRET99"],
      ["r2_osc_plus_pm", "pk_\x1b]0;hi\x07\x1b^test_SECRET99\x1b\\", "SECRET99"],
      ["r2_dcs_plus_osc", "pk_\x1bPfoo\x1b\\\x1b]test_SECRET99\x07", "SECRET99"],
      ["r2_osc_plus_dcs_pct", "pk_%1b]0;hi%07%1bPtest_SECRET99%1b%5c", "SECRET99"],
      ["r2_dcs_plus_osc_json", "pk_\\u001bPfoo\\u001b\\\\\\u001b]test_SECRET99\\u0007", "SECRET99"],
      # [C-3] Selective APC unwrap (both strip_intro_2byte: false and true)
      ["c3_osc_apc_after_underscore", "pk_\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\", "SECRET99"],
      ["c3_osc_apc_mid_prefix", "s\x1b]0;hi\x07\x1b_k_test_SECRET99\x1b\\", "SECRET99"],
      ["c3_dcs_apc", "pk_\x1bPfoo\x1b\\\x1b_test_SECRET99\x1b\\", "SECRET99"],
      ["c3_sos_apc", "pk_\x1bXfoo\x1b\\\x1b_test_SECRET99\x1b\\", "SECRET99"],
      ["c3_pm_apc", "pk_\x1b^foo\x1b\\\x1b_test_SECRET99\x1b\\", "SECRET99"],
      ["c3_c1_osc_apc", "pk_\x9d0;hi\x9c\x1b_test_SECRET99\x1b\\".b, "SECRET99"],
      ["c3_osc_apc_pct", "pk_%1b]0;hi%07%1b_test_SECRET99%1b%5c", "SECRET99"],
      # [C-4] VT100 \x1b7/\x1b8 + non-ident + control strings + CSI fusion guard
      ["c4_v1_esc8", "v1=\x1b8f62822925c2d12a", "f62822925c2d12a"],
      ["c4_v1_esc7", "v1=\x1b7f62822925c2d12a", "f62822925c2d12a"],
      ["c4_v1_osc_esc8", "v1=\x1b]0;hi\x07\x1b8f62822925c2d12a", "f62822925c2d12a"],
      ["c4_v1_dcs_esc8", "v1=\x1bPfoo\x1b\\\x1b8f62822925c2d12a", "f62822925c2d12a"],
      ["c4_v1_apc_esc8", "v1=\x1b_foo\x1b\\\x1b8f62822925c2d12a", "f62822925c2d12a"],
      ["c4_v1_osc_dcs_esc8", "v1=\x1b]0;hi\x07\x1bP\x1b8f62822925c2d12a\x1b\\", "f62822925c2d12a"],
      ["c4_v1_osc_apc_esc8", "v1=\x1b]0;hi\x07\x1b_\x1b8f62822925c2d12a\x1b\\", "f62822925c2d12a"],
      # 8-bit C1 & wrapped secrets & deep >6-pass nesting
      ["c1_csi_raw", "sk_\x9b0mtest_C1RAW99".b, "C1RAW99"],
      ["c1_osc_raw", "err \x9d0;sk\x00_test_C1OSC99\x9c end".b, "C1OSC99"],
      ["osc_wrapped", "err \x1b]0;sk\x00_test_INOSC99\x07 end", "INOSC99"],
      ["deep_pct_evasion", "prefix %2525252525252573k_test_deep99 suffix", "deep99"]
    ]

    cases.each do |name, input, needle|
      out_r = SequelPaymos::Redactor.redact_secrets(input)
      refute_includes out_r.b, needle.b, "redact_secrets leaked #{name}: #{out_r.inspect}"
      assert_includes out_r.b, SequelPaymos::Redactor::REDACTED.b, "redact_secrets missing marker #{name}"

      out_s = SequelPaymos::Redactor.sanitize_for_display(input)
      refute_includes out_s, needle, "sanitize_for_display leaked #{name}: #{out_s.inspect}"
      refute SequelPaymos::Redactor.contains_control_char?(out_s), "sanitize_for_display left control char #{name}"
    end
  end

  def test_scoped_quote_stack_contractions_backslashes_and_challenges
    bearer = "Bear" + "er"

    must_preserve = [
      'WWW-Authenticate: Basic realm="Paymos"',
      'Basic realm="Paymos", charset="UTF-8"',
      "Basic realm=Paymos",
      "#{bearer} error=invalid_token",
      %(log: "a='b" Basic realm='Paymos'),
      %({"msg":"say 'hello"} Basic realm='Paymos'),
      %(log: 'a="b' Basic realm="Paymos"),
      "don't break Basic realm='Paymos'",
      "DON'T break Basic realm='Paymos'",
      "user's Basic realm='Paymos'",
      "we're Basic realm='Paymos'",
      "WE'RE Basic realm='Paymos'",
      "they've Basic realm='Paymos'",
      "we'll Basic realm='Paymos'",
      "he'd Basic realm='Paymos'",
      "I'm seeing Basic realm='Paymos'",
      "I'd keep Basic realm='Paymos'",
      "I've seen Basic realm='Paymos'",
      "I'll try Basic realm='Paymos'",
      "at 3 o'clock Basic realm='Paymos'",
      "at 3 O'CLOCK Basic realm='Paymos'",
      "users' auth failed: Basic realm='Paymos'",
      'users\' auth failed: Basic realm="Paymos"',
      '{"path":"C:\\\\"} Basic realm="Paymos"',
      "path=\\\"C:\\\\\\\\\\\" Basic realm=\\\"Paymos\\\"",
      "path=#{'\\' * 3}\"C:#{'\\' * 11}\" Basic realm=#{'\\' * 3}\"Paymos#{'\\' * 3}\"",
      "{\"outer\":\"{\\\"h\\\":\\\"Basic realm=#{'\\' * 3}\"Paymos#{'\\' * 3}\"\\\"}\"}",
      "\"unclosed\nBasic realm=\"Paymos\"",
      "inv_orders_live_1",
      "orders_live_1",
      "task_live_1",
      "pk_test_****"
    ]

    must_preserve.each do |sample|
      assert_equal sample, SequelPaymos::Redactor.redact_secrets(sample), "false positive on #{sample.inspect}"
    end

    must_redact = [
      ["b'Basic realm='x'", "realm="],
      ["x's Basic realm='x'", "realm="],
      ['msg="a\'Basic realm=\'x\'"', "realm="],
      ["don'T Basic realm='x'", "realm="],
      ['log: a=\"Basic realm=\"ok\"', "realm="],
      ["log: a=#{'\\' * 3}\"Basic realm=#{'\\' * 3}\"ok#{'\\' * 3}\"", "realm="],
      ["{\"outer\":\"{\\\"h\\\":\\\"Basic realm=#{'\\' * 3}\"\\\"}\"}", "realm="],
      ["{\"outer\":\"{\\\"log\\\":\\\"a=#{'\\' * 3}\"Basic realm=#{'\\' * 3}\"ok#{'\\' * 3}\"#{'\\' * 3}\"\\\"}\"}", "realm="],
      ['{"msg":"line1\nBasic realm=","status":"401"}', "realm="],
      ["users' header='Basic realm=' status='401'", "realm="],
      ["HMAC-SHA256 realm=secretVal99", "secretVal99"],
      ['Token realm="Paymos"', "realm="],
      ["Basic realm=user:pass123", "user:pass123"],
      ["Basic realm=dXNlcjpwYXNz+1/2=", "dXNlcjpw"],
      ["#{bearer} error=eyJhbGci.eyJzdWI.sig12345", "eyJhbGci"]
    ]

    must_redact.each do |input, needle|
      out = SequelPaymos::Redactor.redact_secrets(input)
      refute_includes out, needle, "failed to redact #{input.inspect} -> #{out.inspect}"
      assert_includes out, SequelPaymos::Redactor::REDACTED
      assert_equal out, SequelPaymos::Redactor.redact_secrets(out), "non-idempotent redaction"
    end
  end

  def test_aho_corasick_explicit_secrets_anchored_prefix_and_truncate
    secrets = (0...50).map { |i| ("z" * 12) + (65 + (i % 26)).chr + (i % 10).to_s }
    needle = ("a" * 200) + "SECRET_END"
    secrets << needle
    haystack = ("a" * 50_000) + needle

    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    out = SequelPaymos::Redactor.redact_secrets(haystack, *secrets)
    dt_ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0
    assert_operator dt_ms, :<, 100.0, "Aho-Corasick scan took #{dt_ms.round(2)}ms"
    refute_includes out, needle
    assert out.end_with?(SequelPaymos::Redactor::REDACTED)

    # \r\n / \r / \n / 1-space / 2-space explicit secret variants
    crlf_sec = "secretLine1\r\nsecretLine2"
    [
      "err secretLine1\r\nsecretLine2 ok",
      "err secretLine1\nsecretLine2 ok",
      "err secretLine1\rsecretLine2 ok",
      "err secretLine1 secretLine2 ok",
      "err secretLine1  secretLine2 ok"
    ].each do |variant|
      got = SequelPaymos::Redactor.redact_secrets(variant, crlf_sec)
      refute_includes got, "secretLine1", "variant leaked: #{variant.inspect}"
      assert_includes got, SequelPaymos::Redactor::REDACTED
    end

    # Bare 3-char anchored prefixes caught; English-word IDs preserved
    %w[pk_ rk_ sk_ rs_ whsec_ wgt_ inv-pk_ foo/sk_ PK_].each do |bad|
      assert SequelPaymos::Redactor.contains_anchored_secret_prefix?(bad), "must match #{bad}"
    end
    %w[inv_orders_live_1 orders_live_1 task_live_1 inv_desk_live_1 inv_work_test_1 pk].each do |good|
      refute SequelPaymos::Redactor.contains_anchored_secret_prefix?(good), "must not match #{good}"
    end

    # RedactAndTruncate never splits [REDACTED], sanitizes ellipsis, and fails closed on splice
    tr1 = SequelPaymos::Redactor.redact_and_truncate("hello sk_test_abc123 world", 12, "...")
    assert_operator tr1.length, :<=, 12
    refute(tr1.include?("[REDAC") && !tr1.include?(SequelPaymos::Redactor::REDACTED))

    tr2 = SequelPaymos::Redactor.redact_and_truncate("01234567890123456789", 18, "\r\nsk_test_ELLIP99")
    refute_includes tr2, "ELLIP99"
    refute SequelPaymos::Redactor.contains_control_char?(tr2)

    tr3 = SequelPaymos::Redactor.redact_and_truncate("hello sk_tZZZZZZZZZZZZZZZZZZZZ", 22, "est_SPLICE99")
    assert_equal SequelPaymos::Redactor::REDACTED, tr3
  end

  def test_c4_esc_before_redacted_never_fuses_into_csi
    # Must produce "v1=[REDACTED]" and NEVER "v1=EDACTED]" (from \x1b[R CSI fusion)
    assert_equal "v1=[REDACTED]", SequelPaymos::Redactor.sanitize_for_display("v1=\x1b8f62822925c2d12a")
    assert_equal "v1=[REDACTED]", SequelPaymos::Redactor.sanitize_for_display("v1=\x1b7f62822925c2d12a")
  end

  def test_h1_multibyte_utf8_inside_osc_and_dcs_not_falsely_terminated
    # Continuation bytes (0x9C in Ü, 0x9F in ß/😀, etc.) must NEVER terminate OSC/DCS early
    %w[Übung Straße 😀 Привет 支付].each do |word|
      osc_bel = "before \x1b]0;#{word}\x07 after"
      dcs_st = "before \x1bP#{word}\x1b\\ after"
      [osc_bel, dcs_st].each do |sample|
        assert_equal "before  after", SequelPaymos::Redactor.scrub_control_chars(sample),
                     "scrub_control_chars leaked UTF-8 body from #{sample.inspect}"
        assert_equal "before  after", SequelPaymos::Redactor.sanitize_for_display(sample),
                     "sanitize_for_display leaked UTF-8 body from #{sample.inspect}"
      end

      osc_secret = "before \x1b]0;#{word} sk_test_UTF8SEC99\x07 after"
      refute_includes SequelPaymos::Redactor.redact_secrets(osc_secret), "UTF8SEC99"
      refute_includes SequelPaymos::Redactor.sanitize_for_display(osc_secret), "UTF8SEC99"
    end
  end

  def test_h2_adversarial_multikind_and_nested_escape_under_100ms
    all_5_plus_vt = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8"
    all_5_plus_vt_digit = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b1"
    payload_14k = "%252525252578" + (all_5_plus_vt * 500)
    payload_28k = all_5_plus_vt * 1000
    payload_14k_digit = "%252525252578" + (all_5_plus_vt_digit * 500)
    payload_28k_digit = all_5_plus_vt_digit * 1000
    payload_6pass_space = "%252525252520" + (all_5_plus_vt * 500)
    payload_6pass_space_secret = "%252525252520 sk_test_" + (all_5_plus_vt * 500)

    # Note: 14k_6pass_space_sk_test exercises all 7 intermediate passes (R3-C1)
    # across 20 control-stripping modes on 15 KB (147 unique views).
    [
      ["14k_nested_esc_all5_vt", payload_14k, false, 100.0],
      ["28k_all5_vt", payload_28k, false, 100.0],
      ["14k_nested_esc_all5_vt_digit", payload_14k_digit, false, 100.0],
      ["28k_all5_vt_digit", payload_28k_digit, false, 100.0],
      ["14k_6pass_space_all5_vt", payload_6pass_space, false, 100.0],
      ["14k_6pass_space_sk_test_all5_vt", payload_6pass_space_secret, true, 400.0]
    ].each do |name, input, expect_redacted, max_ms|
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      out_r = SequelPaymos::Redactor.redact_secrets(input)
      dt_r = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0
      assert_operator dt_r, :<, max_ms, "#{name} redact_secrets took #{dt_r.round(2)}ms"
      if expect_redacted
        assert_includes out_r, SequelPaymos::Redactor::REDACTED, "#{name} should redact sk_test_"
      else
        assert_equal input, out_r, "#{name} benign input must not false-positive"
      end

      t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      SequelPaymos::Redactor.sanitize_for_display(input)
      dt_s = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t1) * 1000.0
      assert_operator dt_s, :<, max_ms, "#{name} sanitize_for_display took #{dt_s.round(2)}ms"
    end
  end

  def test_r2_c1_view_cap_never_drops_views_silently
    all5 = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b1"
    p1 = all5
    p2 = "%1b]0;a%07%1bPb%1b%5c%1bXc%1b%5c%1b^d%1b%5c%1b_e%1b%5c%1b7%1b1"

    [
      [p1 + p2 + "%25251bPsk_test_%25251b7%25251b8%25251b7%25251b8%25251b%25255c", "sk_test_"],
      [p1 + p2 + "pk%25251b_test_SECRET99%25251b%25255c", "SECRET99"],
      [all5 + "%1b[31m%251b[32mpk\x1b_test_SECRET99\x1b\\", "SECRET99"]
    ].each do |payload, needle|
      out_r = SequelPaymos::Redactor.redact_secrets(payload)
      refute_includes out_r, needle, "R2-C1 redact_secrets leaked #{needle} in #{payload.inspect}"
      assert_includes out_r, SequelPaymos::Redactor::REDACTED

      out_s = SequelPaymos::Redactor.sanitize_for_display(payload)
      refute_includes out_s, needle, "R2-C1 sanitize_for_display leaked #{needle} in #{payload.inspect}"
      assert_includes out_s, SequelPaymos::Redactor::REDACTED
    end

    # View-cap bomb (> MAX_TOTAL_VIEWS=256 unique views across 7 distinct
    # control-transition passes with all5 + 2-byte alpha ESC) must FAIL CLOSED
    # to "[REDACTED]" rather than silently dropping later views.
    layer = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b1\x1bM"
    bomb_parts = [layer]
    6.times do |depth|
      pct = "%" + ("25" * depth)
      bomb_parts << "#{pct}1b]0;a#{pct}07#{pct}1bPb#{pct}1b#{pct}5c#{pct}1bXc#{pct}1b#{pct}5c#{pct}1b^d#{pct}1b#{pct}5c#{pct}1b_e#{pct}1b#{pct}5c#{pct}1b7#{pct}1b1#{pct}1bM"
    end
    bomb = bomb_parts.join + "pk_test_BOMB99"
    assert_equal SequelPaymos::Redactor::REDACTED, SequelPaymos::Redactor.redact_secrets(bomb)
    assert_equal SequelPaymos::Redactor::REDACTED, SequelPaymos::Redactor.sanitize_for_display(bomb)
  end

  def test_r2_c2_control_transition_passes_and_post_strip_decode
    builtin_pocs = [
      ["sk\x1b]%0afoo\x07_test_SECRET99", "SECRET99"],
      ["sk\x1bP%0dfoo\x1b\\_test_SECRET99", "SECRET99"],
      ["%2573k%1b]%25250afoo%07_test_SECRET99", "SECRET99"],
      ["%25252573k\x1b]%0afoo\x07_test_SECRET99", "SECRET99"]
    ]
    builtin_pocs.each do |payload, needle|
      out_r = SequelPaymos::Redactor.redact_secrets(payload)
      refute_includes out_r, needle, "R2-C2 redact_secrets leaked #{needle} in #{payload.inspect}"
      assert_includes out_r, SequelPaymos::Redactor::REDACTED

      out_s = SequelPaymos::Redactor.sanitize_for_display(payload)
      refute_includes out_s, needle, "R2-C2 sanitize_for_display leaked #{needle} in #{payload.inspect}"
      assert_includes out_s, SequelPaymos::Redactor::REDACTED
    end

    explicit_sec = "supersecretpassword123"
    [
      "super\x1b]%0afoo\x07secretpassword123",
      "%2573uper%1b]%25250afoo%07secretpassword123"
    ].each do |payload|
      out_r = SequelPaymos::Redactor.redact_secrets(payload, explicit_sec)
      refute_includes out_r, "secretpassword123", "R2-C2 explicit redact_secrets leaked in #{payload.inspect}"
      assert_includes out_r, SequelPaymos::Redactor::REDACTED

      out_s = SequelPaymos::Redactor.sanitize_for_display(payload, explicit_sec)
      refute_includes out_s, "secretpassword123", "R2-C2 explicit sanitize_for_display leaked in #{payload.inspect}"
      assert_includes out_s, SequelPaymos::Redactor::REDACTED
    end
  end

  def test_r2_c3_dedup_includes_orig_offsets_and_bs_level
    # Two views produce identical runes ("XBasic ..." / "Xv1=..."), but ONLY the
    # DCS view has a NUL boundary gap between "X" and "Basic"/"v1=" allowing match.
    pocs = [
      [
        "\x1b]XBasic SECRET_TOK99\x07\x1bPX\x00B\x00asic SECRET_TOK99\x1b\\",
        "\x1bPX\x00B\x00asic [REDACTED]\x1b\\",
        "\x1bPX\x00B\x00asic SECRET_TOK99",
        true
      ],
      [
        "\x1b]Xv1=a1b2c3d4e5f60718293a4b5c6d7e8f90\x07\x1bPX\x00v\x001=a1b2c3d4e5f60718293a4b5c6d7e8f90\x1b\\",
        "\x1bPX\x00v\x001=[REDACTED]\x1b\\",
        "\x1bPX\x00v\x001=a1b2c3d4e5f60718",
        true
      ],
      [
        "%1b]XBasic SECRET_TOK99%07%1bPX%00B%00asic SECRET_TOK99%1b%5c",
        "%1bPX%00B%00asic [REDACTED]%1b%5c",
        "%1bPX%00B%00asic SECRET_TOK99",
        false
      ],
      [
        "%1b]Xv1=a1b2c3d4e5f60718293a4b5c6d7e8f90%07%1bPX%00v%001=a1b2c3d4e5f60718293a4b5c6d7e8f90%1b%5c",
        "%1bPX%00v%001=[REDACTED]%1b%5c",
        "%1bPX%00v%001=a1b2c3d4e5f60718",
        false
      ]
    ]
    pocs.each do |payload, expected_sub, forbidden_sub, scrubbed_empty|
      out_r = SequelPaymos::Redactor.redact_secrets(payload)
      assert_includes out_r, expected_sub, "R2-C3 redact_secrets failed to redact DCS copy: #{out_r.inspect}"
      refute_includes out_r, forbidden_sub, "R2-C3 redact_secrets leaked DCS copy: #{out_r.inspect}"

      out_s = SequelPaymos::Redactor.sanitize_for_display(payload)
      if scrubbed_empty
        assert_equal "", out_s, "R2-C3 sanitize_for_display should scrub raw control strings cleanly"
      else
        assert_includes out_s, expected_sub, "R2-C3 sanitize_for_display failed to redact DCS copy: #{out_s.inspect}"
        refute_includes out_s, forbidden_sub, "R2-C3 sanitize_for_display leaked DCS copy: #{out_s.inspect}"
      end
    end
  end

  def test_r2_c4_ansi_split_exceeding_max_decode_passes_fails_closed
    [
      "%252525252525\x1b[31m61",
      "%252525252525\x1b[31m252525252561",
      "%252525252525%1b[31m2561"
    ].each do |payload|
      assert_equal SequelPaymos::Redactor::REDACTED,
                   SequelPaymos::Redactor.redact_secrets(payload),
                   "R2-C4 redact_secrets must fail closed on #{payload.inspect}"
      assert_equal SequelPaymos::Redactor::REDACTED,
                   SequelPaymos::Redactor.sanitize_for_display(payload),
                   "R2-C4 sanitize_for_display must fail closed on #{payload.inspect}"
    end
  end

  def test_r3_c1_intermediate_decode_passes_in_constant_event_runs
    builtin_pocs = [
      ["%2573k%1b]0;hi%07_test_%25252520SECRET99", "SECRET99"],
      ["%2573k%1b[31m_test_%25252520SECRET99", "SECRET99"],
      ["%2542earer%1b]0;hi%07 AB%25252520SECRETTOKEN99", "SECRETTOKEN99"],
      ["%25761=%1b]0;hi%070123456789abcdef%25252567", "0123456789abcdef"],
      ["%73k\x1b[31m_test_%252520SECRET99", "SECRET99"]
    ]
    builtin_pocs.each do |payload, needle|
      out_r = SequelPaymos::Redactor.redact_secrets(payload)
      refute_includes out_r, needle, "R3-C1 redact_secrets leaked #{needle} in #{payload.inspect} -> #{out_r.inspect}"
      assert_includes out_r, SequelPaymos::Redactor::REDACTED

      out_s = SequelPaymos::Redactor.sanitize_for_display(payload)
      refute_includes out_s, needle, "R3-C1 sanitize_for_display leaked #{needle} in #{payload.inspect} -> #{out_s.inspect}"
      assert_includes out_s, SequelPaymos::Redactor::REDACTED
    end

    explicit_payload = "%2573uper%1b]0;hi%07secret%25252520123"
    explicit_secret = "supersecret%2520123"
    out_r = SequelPaymos::Redactor.redact_secrets(explicit_payload, explicit_secret)
    refute_includes out_r, "123", "R3-C1 explicit redact_secrets leaked: #{out_r.inspect}"
    assert_includes out_r, SequelPaymos::Redactor::REDACTED

    out_s = SequelPaymos::Redactor.sanitize_for_display(explicit_payload, explicit_secret)
    refute_includes out_s, "123", "R3-C1 explicit sanitize_for_display leaked: #{out_s.inspect}"
    assert_includes out_s, SequelPaymos::Redactor::REDACTED
  end

  def test_r3_c2_dcs_sos_with_2byte_alpha_esc
    pocs = [
      ["\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"],
      ["\x1bXpk\x1bE_live_PUBTOK99\x1b\\", "PUBTOK99"],
      ["\x1bPwhsec\x1bc_WEBHOOK99\x1b\\", "WEBHOOK99"],
      ["\x1bPBasic\x1bM dXNlcjpzZWNyZXQ=\x1b\\", "dXNlcjpzZWNyZXQ="],
      ["\x1bXToken\x1bE tok_secret_99\x1b\\", "tok_secret_99"],
      ["\x1bPHMAC-SHA256\x1bc sig_secret_99\x1b\\", "sig_secret_99"],
      ["\x1bXv1=\x1bM0123456789abcdef\x1b\\", "0123456789abcdef"],
      ["%1bPsk%1bM_test_SECRET99%1b%5c", "SECRET99"],
      ["\x1bPsk\x1bM_test_SECRET99", "SECRET99"],
      ["\x1bXpk\x1bE_live_PUBTOK99", "PUBTOK99"],
      ["\x1b]0;hi\x07\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"]
    ]
    pocs.each do |payload, needle|
      out_r = SequelPaymos::Redactor.redact_secrets(payload)
      refute_includes out_r, needle, "R3-C2 redact_secrets leaked #{needle} in #{payload.inspect} -> #{out_r.inspect}"
      assert_includes out_r, SequelPaymos::Redactor::REDACTED,
                      "R3-C2 redact_secrets missing REDACTED for #{payload.inspect} -> #{out_r.inspect}"

      out_s = SequelPaymos::Redactor.sanitize_for_display(payload)
      refute_includes out_s, needle, "R3-C2 sanitize_for_display leaked #{needle} in #{payload.inspect} -> #{out_s.inspect}"
    end
  end

  def test_m9_redact_secrets_preserves_binary_or_returns_valid_utf8
    bin_in = "err \xFF sk_test_bin99".b
    bin_out = SequelPaymos::Redactor.redact_secrets(bin_in)
    assert_equal Encoding::BINARY, bin_out.encoding
    refute_includes bin_out, "bin99".b

    bad_utf8 = "err \xFF sk_test_utf99".dup.force_encoding(Encoding::UTF_8)
    utf8_out = SequelPaymos::Redactor.redact_secrets(bad_utf8)
    assert_equal Encoding::UTF_8, utf8_out.encoding
    assert utf8_out.valid_encoding?
    refute_includes utf8_out, "utf99"
  end
end
