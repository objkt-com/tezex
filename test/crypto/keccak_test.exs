defmodule Tezex.Crypto.KeccakTest do
  use ExUnit.Case, async: true
  doctest Tezex.Crypto.Keccak, import: true

  alias Tezex.Crypto.Keccak

  # Inputs around the 136-byte block: 135 bytes take a single 0x81 padding byte, 136 bytes a
  # whole padding block
  @vectors [
    {135, "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"},
    {136, "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"},
    {137, "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39"},
    {272, "cf7fcd4f705ee749930d19ca84561a9bf62516bd90a471545fa2f49fdc7e63c8"},
    {1000, "b6a4ac1f51884d71f30fa397a5e155de3099e11fc0edef5d08b646e621e19de9"}
  ]

  test "hashes inputs of one or more blocks" do
    for {length, digest} <- @vectors do
      assert Keccak.hash256(String.duplicate("a", length)) |> Base.encode16(case: :lower) ==
               digest
    end
  end
end
