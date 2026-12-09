defmodule Tezex.Crypto.Keccak do
  @moduledoc """
  Keccak-256, the hash of the EVM.

  It is not SHA3-256: the two share the Keccak-f[1600] permutation but pad the input with a
  different byte, so `:crypto.hash(:sha3_256, data)` gives another digest.
  """
  import Bitwise

  # 1600-bit state minus 2 × 256 bits of capacity, in bytes
  @rate 136
  @mask 0xFFFFFFFFFFFFFFFF

  @round_constants [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008
  ]

  # Rotation of the lane at x + 5y
  @rotations {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2,
              61, 56, 14}

  # The pi step moves the lane at (x, y) to (y, 2x + 3y): lane j = x' + 5y' comes from
  # (3y' + x', x'), with its rotation
  @pi (for j <- 0..24 do
         {x, y} = {rem(j, 5), div(j, 5)}
         source = rem(3 * y + x, 5) + 5 * x
         {source, elem(@rotations, source)}
       end)

  @doc """
  Hashes `data` with Keccak-256.

  ## Examples
      iex> hash256("") |> Base.encode16(case: :lower)
      "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
      iex> hash256("abc") |> Base.encode16(case: :lower)
      "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
  """
  @spec hash256(binary()) :: <<_::256>>
  def hash256(data) when is_binary(data) do
    state = data |> pad() |> absorb(Tuple.duplicate(0, 25))
    for i <- 0..3, into: <<>>, do: <<elem(state, i)::little-64>>
  end

  defp pad(data) do
    case @rate - rem(byte_size(data), @rate) do
      1 -> data <> <<0x81>>
      n -> data <> <<0x01, 0::size((n - 2) * 8), 0x80>>
    end
  end

  defp absorb(<<>>, state) do
    state
  end

  defp absorb(<<block::binary-size(@rate), rest::binary>>, state) do
    lanes = for <<lane::little-64 <- block>>, do: lane

    lanes
    |> Enum.with_index()
    |> Enum.reduce(state, fn {lane, i}, state ->
      put_elem(state, i, bxor(elem(state, i), lane))
    end)
    |> permute()
    |> then(&absorb(rest, &1))
  end

  defp permute(state), do: Enum.reduce(@round_constants, state, &round/2)

  defp round(constant, a) do
    # theta
    c = List.to_tuple(for x <- 0..4, do: column_parity(a, x))

    d =
      for x <- 0..4 do
        bxor(elem(c, rem(x + 4, 5)), rotl(elem(c, rem(x + 1, 5)), 1))
      end
      |> List.to_tuple()

    # rho and pi
    b = List.to_tuple(for {i, r} <- @pi, do: rotl(bxor(elem(a, i), elem(d, rem(i, 5))), r))

    # chi
    a =
      for y <- 0..4, x <- 0..4 do
        lane = elem(b, x + 5 * y)
        next = elem(b, rem(x + 1, 5) + 5 * y)
        after_next = elem(b, rem(x + 2, 5) + 5 * y)
        bxor(lane, band(bnot(next), after_next))
      end

    # iota
    [first | rest] = a
    List.to_tuple([bxor(first, constant) | rest])
  end

  defp column_parity(a, x) do
    elem(a, x)
    |> bxor(elem(a, x + 5))
    |> bxor(elem(a, x + 10))
    |> bxor(elem(a, x + 15))
    |> bxor(elem(a, x + 20))
  end

  defp rotl(lane, 0), do: lane
  defp rotl(lane, n), do: band(bor(lane <<< n, lane >>> (64 - n)), @mask)
end
