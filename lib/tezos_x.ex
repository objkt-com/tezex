defmodule Tezex.TezosX do
  @moduledoc """
  Address aliases between the Michelson and EVM runtimes of Tezos X.

  An account of one runtime has an alias in the other, derived from its address.
  `evm_alias/1` and `tezos_alias/1` derive the alias of a native address. Deriving the alias of
  an alias doesn't return the original address: `origin_of/2` looks it up on chain.
  """
  alias Tezex.Crypto
  alias Tezex.Crypto.Base58Check
  alias Tezex.Crypto.Keccak

  @prefix_tz1 <<6, 161, 159>>
  @prefix_tz2 <<6, 161, 161>>
  @prefix_tz3 <<6, 161, 164>>
  @prefix_tz4 <<6, 161, 166>>
  @prefix_tz5 <<6, 161, 169>>
  @prefix_kt1 <<2, 90, 121>>

  # The EVM alias of a tz1, tz2 or tz3 account is the CREATE2 address of a rescue wallet for its
  # key: a minimal proxy to the implementation of its key type, with the key hash appended.
  # The wallet can be deployed on other EVM chains, so that funds sent to the alias there can be
  # recovered with the Tezos key. These values are part of every such alias.

  # Safe singleton factory, at the same address on every chain Safe supports
  @factory <<0x914D7FEC6AAC8CD542E72BCA78B30650D45643D7::160>>
  # keccak256("tezosx.rescue.v1")
  @salt <<0x9B8BB449A3D23B110D8C46424BA9B40748AC28BC7B99B7422A272950E17BB1D8::256>>
  # Low 20 bytes of keccak256("tezosx.rescue.guard"): the wallet's initcode reverts when this
  # address has code, which it has on Etherlink
  @guard <<0x3822D2FE3DCE6CE4F4C7F274E2415FA3FAE66C3E::160>>
  @impl_tz1 <<0xFEE60E905D91905DF9CD6BF8153976E9D77D5051::160>>
  @impl_tz2 <<0x47C81E55F51344D80A8E85C2ADD86257B51EA3D2::160>>
  @impl_tz3 <<0x894B62C61B208184B80FD72803811BA35D818112::160>>

  # PUSH20 guard; EXTCODESIZE; ISZERO; PUSH1 0x1e; JUMPI; PUSH1 0; DUP1; REVERT; JUMPDEST;
  # then return the 65 bytes of runtime code that follow
  @initcode_head <<0x73, @guard::binary, 0x3B15601E57600080FD5B604180602A6000396000F3::168>>
  # EIP-1167 minimal proxy, around the implementation address
  @proxy_head <<0x363D3D373D3D3D363D73::80>>
  @proxy_tail <<0x5AF43D82803E903D91602B57FD5BF3::120>>

  @doc """
  Derives the EVM alias of a Tezos address.

  ## Examples
      iex> evm_alias("tz1aygVpocoeEMU89vXk92sMHqPYFNZVgvrh")
      {:ok, "0x0ea7865238580e0d8f0d2ca196d3b672dea705ad"}
      iex> evm_alias("tz4HQ8VeXAyrZMhES1qLMJAc9uAVXjbMpS8u")
      {:ok, "0xa8e51b1cffe60538fadd7e3ab1d0412458cc2849"}
      iex> evm_alias("tz5M24YCr6jPP3Uk5zkiPjtMkWC3tdok7YXg")
      {:ok, "0xed428b9de6c00699019959d18396146bab29003f"}
      iex> evm_alias("KT1Uik8kf8QBs4JoFCbeJBVaEwozebEjoEXQ")
      {:ok, "0x9ae7fe293cbb7c039fd4139295f60fd945d99b5c"}
      iex> evm_alias("KT1Uik8kf8QBs4JoFCbeJBVaEwozebEjoEXX")
      {:error, :invalid_address}
      iex> evm_alias("KT1Uik8kf8QBs4JoFCbeJBVaEwozebEjoEXQ%default")
      {:error, :invalid_address}
  """
  @spec evm_alias(String.t()) :: {:ok, String.t()} | {:error, :invalid_address}
  # decoding time grows with the square of the input length, so check the length first
  def evm_alias(address) when byte_size(address) == 36 do
    case Base58Check.decode_check(address) do
      {:ok, <<@prefix_tz1, pkh::binary-size(20)>>} -> {:ok, rescue_alias(@impl_tz1, pkh)}
      {:ok, <<@prefix_tz2, pkh::binary-size(20)>>} -> {:ok, rescue_alias(@impl_tz2, pkh)}
      {:ok, <<@prefix_tz3, pkh::binary-size(20)>>} -> {:ok, rescue_alias(@impl_tz3, pkh)}
      {:ok, <<@prefix_tz4, _::binary-size(20)>>} -> {:ok, hashed_alias(address)}
      {:ok, <<@prefix_tz5, _::binary-size(20)>>} -> {:ok, hashed_alias(address)}
      {:ok, <<@prefix_kt1, _::binary-size(20)>>} -> {:ok, hashed_alias(address)}
      _ -> {:error, :invalid_address}
    end
  end

  def evm_alias(_address) do
    {:error, :invalid_address}
  end

  @doc """
  Derives the Tezos alias, a KT1 address, of an EVM address. The case of the hex digits doesn't
  matter.

  ## Examples
      iex> tezos_alias("0xCCEF676171871A48BBD6E2BE75BBCC09D38830C5")
      {:ok, "KT1TLraR9PboPAvxLKYQs9eU4n75rGFJTbWk"}
      iex> tezos_alias("0xccef676171871a48bbd6e2be75bbcc09d38830c5")
      {:ok, "KT1TLraR9PboPAvxLKYQs9eU4n75rGFJTbWk"}
      iex> tezos_alias("0x1234")
      {:error, :invalid_address}
      iex> tezos_alias("0xccef676171871a48bbd6e2be75bbcc09d38830cg")
      {:error, :invalid_address}
  """
  @spec tezos_alias(String.t()) :: {:ok, String.t()} | {:error, :invalid_address}
  def tezos_alias("0x" <> hex = address) when byte_size(hex) == 40 do
    case Base.decode16(hex, case: :mixed) do
      {:ok, _} ->
        hash = address |> String.downcase() |> Blake2.hash2b(20)
        {:ok, Base58Check.encode(hash, @prefix_kt1)}

      :error ->
        {:error, :invalid_address}
    end
  end

  def tezos_alias(_address) do
    {:error, :invalid_address}
  end

  # Runtime gateway precompile of the EVM runtime
  @gateway "0xff00000000000000000000000000000000000007"
  # keccak256("originOf(string,uint8)")[0..4]
  @origin_of_selector <<0xE3D35459::32>>
  @runtime_tezos 0
  @runtime_evm 1

  @doc """
  Tells whether `address` is an alias, and if so of which account, by asking the EVM node at
  `evm_rpc_url`.

  An account of one runtime has an alias in the other runtime, a separate address that stands
  for it there: the Tezos account `tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx` has the EVM alias
  `0xccef676171871a48bbd6e2be75bbcc09d38830c5`. Nothing in an address says whether it is an
  account or an alias; the chain records which.

  `address` is a Tezos (tz1 to tz5, KT1) or an EVM (0x) address. Returns:
  - `{:ok, {:alias, native_address}}`: `address` is the alias of `native_address`, an account of
    the other runtime
  - `{:ok, :native}`: `address` is an account of its own runtime
  - `{:ok, :unknown}`: the chain has no record of `address`

  An alias recorded before the Etherlink 8 kernel keeps its address, which `evm_alias/1` doesn't
  derive anymore: only this lookup finds its native address.

  ## Examples
      iex> origin_of("http://127.0.0.1:1", "0x1234")
      {:error, :invalid_address}
      iex> origin_of("127.0.0.1:1", "tz1KqTpEZ7Yob7QbPE4Hy4Wo8fHG8LhKxZSx")
      {:error, :invalid_url}
  """
  @spec origin_of(String.t(), String.t()) ::
          {:ok, :native | :unknown | {:alias, String.t()}}
          | {:error,
             :invalid_address
             | :invalid_url
             | Tezex.Rpc.transport_error()
             | {:rpc_error, map()}
             | {:unexpected_response, term()}}
  def origin_of(evm_rpc_url, address) do
    with {:ok, runtime} <- runtime(address),
         :ok <- check_url(evm_rpc_url),
         data = @origin_of_selector <> <<64::256, runtime::256>> <> abi_string(address),
         {:ok, result} <- eth_call(evm_rpc_url, @gateway, data) do
      decode_origin(result)
    end
  end

  defp runtime("0x" <> _ = address) do
    case tezos_alias(address) do
      {:ok, _} -> {:ok, @runtime_evm}
      error -> error
    end
  end

  defp runtime(address) do
    with {:error, _} <- Crypto.validate_address(address),
         {:error, _} <- Crypto.validate_originated_address(address) do
      {:error, :invalid_address}
    else
      :ok -> {:ok, @runtime_tezos}
    end
  end

  # Finch raises on any other scheme
  defp check_url(url) do
    case URI.parse(url) do
      %URI{scheme: "http"} -> :ok
      %URI{scheme: "https"} -> :ok
      _ -> {:error, :invalid_url}
    end
  end

  # A dynamic ABI value: its length, then its bytes padded to a multiple of 32
  defp abi_string(string) do
    padding = rem(32 - rem(byte_size(string), 32), 32)
    <<byte_size(string)::256, string::binary, 0::size(padding * 8)>>
  end

  # (uint8 kind, uint8 homeRuntime, string nativeAddress), kind 0 unknown, 1 native, 2 alias
  defp decode_origin(<<0::256, _::binary>>) do
    {:ok, :unknown}
  end

  defp decode_origin(<<1::256, _::binary>>) do
    {:ok, :native}
  end

  defp decode_origin(<<2::256, _home::256, offset::256, _::binary>> = result) do
    case result do
      <<_::binary-size(^offset), size::256, native::binary-size(size), _::binary>> ->
        {:ok, {:alias, native}}

      _ ->
        {:error, {:unexpected_response, result}}
    end
  end

  defp decode_origin(result) do
    {:error, {:unexpected_response, result}}
  end

  defp eth_call(url, to, data) do
    params = [%{to: to, data: "0x" <> Base.encode16(data, case: :lower)}, "latest"]
    body = Jason.encode!(%{jsonrpc: "2.0", id: 1, method: "eth_call", params: params})

    Finch.build(:post, url, [{"content-type", "application/json"}], body)
    |> Finch.request(Tezex.Finch)
    |> case do
      {:ok, %Finch.Response{status: 200, body: body}} -> decode_eth_call(body)
      {:ok, resp} -> {:error, {:http_status, resp}}
      {:error, e} -> {:error, {:transport, e}}
    end
  end

  defp decode_eth_call(body) do
    with {:ok, json} <- Jason.decode(body),
         %{"result" => "0x" <> hex} <- json,
         {:ok, result} <- Base.decode16(hex, case: :mixed) do
      {:ok, result}
    else
      {:error, %Jason.DecodeError{} = e} -> {:error, {:decode, e}}
      %{"error" => error} -> {:error, {:rpc_error, error}}
      _ -> {:error, {:unexpected_response, body}}
    end
  end

  defp rescue_alias(implementation, pkh) do
    initcode = @initcode_head <> @proxy_head <> implementation <> @proxy_tail <> pkh
    create2 = Keccak.hash256(<<0xFF>> <> @factory <> @salt <> Keccak.hash256(initcode))
    <<_::binary-size(12), hash::binary-size(20)>> = create2
    "0x" <> Base.encode16(hash, case: :lower)
  end

  defp hashed_alias(address) do
    <<hash::binary-size(20), _::binary>> = Keccak.hash256(address)
    "0x" <> Base.encode16(hash, case: :lower)
  end
end
