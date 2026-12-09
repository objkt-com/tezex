defmodule Tezex.TezosXTest do
  use ExUnit.Case, async: true
  doctest Tezex.TezosX, import: true

  alias Tezex.TezosX

  @rescue_aliases [
    {"tz1WDRuEornRTSHFTgnwC5LPRQThxbZqofiF", "0x1975f732fea2a37de36e40017b907d6562ffce7d"},
    {"tz1cgbBXC99Tkv26pxXDcFExd5agYtJKp6Ko", "0xcd9737deee8444f5c277bee986586de00b5b5d2b"},
    {"tz1cEFKy9mT7yfTZX9yAGn4ZiFC77wxf5WC3", "0xf45fb97fc5d9785f1075bf86e050c608b601faaf"},
    {"tz1aAdmy1MiGhnRkw8RWS6xbUpTuSRh3ZB4y", "0xcdb4d002582717fa10060665ec598ac68590072a"},
    {"tz2BCeQSi5ETyKJsob61pWCoQvoGtsrJBEt2", "0x29dd12971b4b7f5741334ab0cd72fe9706e2e2cd"},
    {"tz2DQNNCg1zbmNEMbYFK9sn1JakSkdkGy525", "0x3915cb0424fa0a7f08cf4f78aa9a6910177272b1"},
    {"tz2RteZE6H6r4YSX7PwHDiEodx1j365BS6Zw", "0x78cd291942fdd47a55cea942adbdc35782f1a254"},
    {"tz2Cv1duW3gb9j6yV4u3CzqkbrH2XYQuacu3", "0x3fdbb367414d2426d2549fa4f5429623d3c19c52"},
    {"tz2K1exM7pLKyUtVTKqtDo6zFwv98trFxqBc", "0x40f2c21437e12669dbf98d5035b21c6141c7bb69"},
    {"tz3bqAfFRnSA6dfPRG8XR6MBMmo6HZTTG44V", "0xc75658fcee30564ffda5e61c48cdebd47eb0633e"},
    {"tz3UddKLx4bhUxev77uHWuy9UqDk1VHeDpfQ", "0x3ea387c764b0d48b8416e19a5d68d0219b9c13dd"},
    {"tz3bxdqRaqmfQ8V8aNPtJC3sg29GKMtAxSo4", "0xbc46edf18e7c5d62ae88c8796a490c491cccdda2"},
    {"tz3N5sNfWMwWLiUC65vH43rpHKDNYLGyrEnc", "0xee9440608815f399d8fd197cd5ead96dbcef288b"}
  ]

  # Returned by the shadownet EVM node's tez_getTezosEthereumAddress
  @node_aliases [
    {"tz1Pwup5AESnpZcfyahtTv7bUJFKHkohzqug", "0x9a0ed5fe2459878f48db874fb4242bc3c843b788"},
    {"tz1Kpx6wtHMc2m346MqrBJkyGFKqPPGiNueV", "0x36ac4b6aa35d7a0a4d3140d42b991b9026813dcb"},
    {"tz2Ac2prGDQTDTVK8YFxUTrLjKAwFE4XNN91", "0xeefbfc15a7c72aaa4ff2d3f55266a58a89f55b8b"},
    {"tz3gd498oycyHF62JiWqFUW2pF86zjt7zkm2", "0xde519102542c3ce7ba610b49114f0304e9d5bee8"},
    {"KT1PAqNFyNY99eMckzyjW7zBtfDboe6pwiZF", "0xa3fbea13baf970cca54ac224184ddefcf35da4b0"}
  ]

  test "evm_alias/1 derives the rescue wallet address of tz1, tz2 and tz3 accounts" do
    for {address, evm_alias} <- @rescue_aliases do
      assert TezosX.evm_alias(address) == {:ok, evm_alias}
    end
  end

  test "evm_alias/1 matches the aliases of the EVM node" do
    for {address, evm_alias} <- @node_aliases do
      assert TezosX.evm_alias(address) == {:ok, evm_alias}
    end
  end

  test "origin_of/2 returns a transport error when the node is unreachable" do
    # Nothing listens on port 1
    assert {:error, {:transport, _}} =
             TezosX.origin_of("http://127.0.0.1:1", "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx")
  end

  describe "origin_of/2" do
    @describetag :tezos

    @evm_rpc "https://node.shadownet.etherlink.com"

    test "finds the native address of an alias" do
      assert TezosX.origin_of(@evm_rpc, "0xccef676171871a48bbd6e2be75bbcc09d38830c5") ==
               {:ok, {:alias, "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx"}}
    end

    test "classifies a native account" do
      assert TezosX.origin_of(@evm_rpc, "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx") == {:ok, :native}
    end

    test "returns :unknown for an address without record" do
      assert TezosX.origin_of(@evm_rpc, "0x0bca4edcd3b580168c9948d6b117d97ca00ce896") ==
               {:ok, :unknown}
    end
  end
end
