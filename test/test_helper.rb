# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "minitest/autorun"
require "sequel"
require "sequel_paymos"
require "json"
require "digest"

module SequelPaymosTestHelper
  FIXTURE_CONTRACT_PATH = File.expand_path("fixtures/contract.json", __dir__)
  EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"

  def load_contract
    @contract ||= JSON.parse(File.read(FIXTURE_CONTRACT_PATH, encoding: "UTF-8"))
  end

  def fresh_sqlite_db
    db = Sequel.sqlite
    SequelPaymos::Migration.create_tables(db)
    db
  end
end
