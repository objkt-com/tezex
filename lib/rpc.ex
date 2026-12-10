defmodule Tezex.Rpc do
  @moduledoc """
  Send transactions to the Tezos network.

  `send_operation/4` is the main function, see tests for usage.
  """

  alias Tezex.Crypto
  alias Tezex.Crypto.Base58Check
  alias Tezex.Forge
  alias Tezex.ForgeOperation
  alias Tezex.Rpc
  alias Tezex.Rpc.EntrypointCache
  alias Tezex.Fee

  @type t() :: %__MODULE__{
          endpoint: binary(),
          chain_id: binary(),
          headers: Finch.Request.headers(),
          opts: Finch.request_opts()
        }
  @type encoded_private_key() :: <<_::32, _::_*8>>
  @type transaction() :: map()
  @type operation() :: map()
  @type preapplied_operations() :: map()

  @type transport_error() ::
          {:transport, Exception.t()}
          | {:http_status, Finch.Response.t()}
          | {:decode, Jason.DecodeError.t()}

  @type error_reason() ::
          transport_error()
          | {:missing_keys, [String.t()]}
          | {:preapply_failed, list()}
          | {:unexpected_response, term()}
          | {:invalid_counter, term()}
          | {:invalid_balance, term()}
          | {:no_such_entrypoint, binary()}
          | {:invalid_address, binary()}
          | {:invalid_entrypoint, binary()}
          | :no_transactions

  # KT1, tz1, tz2, tz3, tz4, tz5
  @address_prefixes [
    <<2, 90, 121>>,
    <<6, 161, 159>>,
    <<6, 161, 161>>,
    <<6, 161, 164>>,
    <<6, 161, 166>>,
    <<6, 161, 169>>
  ]

  defstruct [:endpoint, chain_id: "main", headers: [], opts: []]

  @spec prepare_operation(
          nonempty_list(transaction()),
          nonempty_binary(),
          integer(),
          nonempty_binary()
        ) :: operation()
  def prepare_operation([_ | _] = transactions, wallet_address, counter, branch) do
    transactions_length = length(transactions)
    hard_gas_limit_per_content = div(Fee.hard_gas_limit_per_operation(), transactions_length)

    hard_storage_limit_per_content =
      div(Fee.hard_storage_limit_per_operation(), transactions_length)

    contents =
      transactions
      |> Enum.with_index(counter)
      |> Enum.map(fn {content, counter} ->
        content = Map.put(content, "source", wallet_address)
        gas_limit = min(hard_gas_limit_per_content, Fee.default_gas_limit(content))
        storage_limit = min(hard_storage_limit_per_content, Fee.default_storage_limit(content))

        Map.merge(content, %{
          "counter" => Integer.to_string(counter),
          "gas_limit" => Integer.to_string(gas_limit),
          "storage_limit" => Integer.to_string(storage_limit),
          "fee" => "0"
        })
      end)

    %{
      "branch" => branch,
      "contents" => put_default_fee(contents)
    }
  end

  # The first content pays the gas for checking the signature, which grows with the size of the
  # operation, and fill_operation_fee/3 takes the gas limit from the simulation. So the first
  # content, which pays the whole fee once it is filled, is simulated with the default fee, not 0,
  # raised when needed so it takes as many bytes as the largest whole fee: the signed operation is
  # then never bigger than the simulated one.
  # A content that doesn't forge keeps fee 0: preapply_operation/4 returns the forge error.
  defp put_default_fee([first | rest] = contents) do
    with {:ok, fee} <- Fee.default_fee(first, Fee.default_gas_limit(first)),
         {:ok, max_total_fee} <- max_total_fee(contents) do
      fee = max(fee, smallest_fee_of_size(max_total_fee))
      [%{first | "fee" => Integer.to_string(fee)} | rest]
    else
      {:error, _} -> contents
    end
  end

  # The largest fee fill_operation_fee/3 computes for these contents with its default reserves:
  # each content's gas limit and the gas reserve stand in for its consumed gas.
  defp max_total_fee(contents) do
    Enum.reduce_while(contents, {:ok, 0}, fn content, {:ok, total} ->
      gas_limit = String.to_integer(content["gas_limit"]) + Fee.default_gas_reserve()

      case Fee.default_fee(content, gas_limit) do
        {:ok, fee} -> {:cont, {:ok, total + fee}}
        error -> {:halt, error}
      end
    end)
  end

  # The smallest fee forged on as many bytes as `fee`.
  defp smallest_fee_of_size(fee) do
    128 ** (byte_size(Forge.forge_nat(fee)) - 1)
  end

  @spec fill_operation_fee(operation(), list(preapplied_operations()),
          gas_limit: non_neg_integer(),
          storage_limit: non_neg_integer(),
          gas_reserve: non_neg_integer(),
          burn_reserve: non_neg_integer()
        ) :: {:ok, operation()} | {:error, ForgeOperation.error_reason()}
  def fill_operation_fee(operation, preapplied_operations, opts \\ []) do
    gas_limit = Keyword.get(opts, :gas_limit)
    storage_limit = Keyword.get(opts, :storage_limit)
    gas_reserve = Keyword.get(opts, :gas_reserve, Fee.default_gas_reserve())
    burn_reserve = Keyword.get(opts, :burn_reserve, Fee.default_gas_reserve())

    number_contents = length(preapplied_operations)

    contents =
      Enum.map(preapplied_operations, fn content ->
        if validation_passes(content["kind"]) == 3 do
          # The reserves go on the limits computed from the simulation, never on the caller's.
          {content_gas_reserve, content_burn_reserve} =
            if content["kind"] in ~w(origination transaction) do
              {gas_reserve, burn_reserve}
            else
              {0, 0}
            end

          gas_limit_new =
            if is_nil(gas_limit) do
              consumed_gas =
                get_preapplied_operation_values(content, fn x ->
                  v =
                    Map.get(x, "consumed_milligas", "0")
                    |> String.to_integer()

                  ceil(v / 1000)
                end)
                |> Enum.reduce(&(&1 + &2))

              consumed_gas + content_gas_reserve
            else
              div(gas_limit, number_contents)
            end

          storage_limit_new =
            if is_nil(storage_limit) do
              paid_storage_size_diff =
                get_preapplied_operation_values(
                  content,
                  fn x ->
                    Map.get(x, "paid_storage_size_diff", "0")
                    |> String.to_integer()
                  end
                )
                |> Enum.reduce(&(&1 + &2))

              burned =
                get_preapplied_operation_values(content, fn x ->
                  allocated_destination_contract? =
                    not is_nil(Map.get(x, "allocated_destination_contract"))

                  originated_contracts? = not is_nil(Map.get(x, "originated_contracts"))

                  if allocated_destination_contract? or originated_contracts? do
                    257
                  else
                    0
                  end
                end)
                |> Enum.reduce(&(&1 + &2))

              paid_storage_size_diff + burned + content_burn_reserve
            else
              div(storage_limit, number_contents)
            end

          content = Map.drop(content, ~w(metadata))

          extra_size = 1 + div(Fee.extra_size(content["source"]), number_contents)

          content = %{
            content
            | "gas_limit" => Integer.to_string(gas_limit_new),
              "storage_limit" => Integer.to_string(storage_limit_new),
              "fee" => "0"
          }

          case Fee.calculate_fee(content, gas_limit_new, extra_size: extra_size) do
            {:ok, fee} -> {:ok, content, fee}
            err -> err
          end
        else
          {:ok, content, 0}
        end
      end)

    first_error = Enum.find(contents, &(elem(&1, 0) == :error))

    if is_nil(first_error) do
      fee = contents |> Enum.map(&elem(&1, 2)) |> Enum.sum()
      {:ok, %{operation | "contents" => contents |> Enum.map(&elem(&1, 1)) |> put_total_fee(fee)}}
    else
      first_error
    end
  end

  # The first content pays the whole operation's fee, the others keep fee 0.
  defp put_total_fee(contents, 0) do
    contents
  end

  defp put_total_fee([first | rest], fee) do
    [Map.put(first, "fee", Integer.to_string(fee)) | rest]
  end

  defp get_preapplied_operation_values(op, value_fun) do
    metadata = Map.get(op, "metadata", %{})
    internal_operation_results = Map.get(metadata, "internal_operation_results", [])
    operation_result = Map.get(metadata, "operation_result")

    internal_operation_values =
      Enum.map(internal_operation_results, fn r ->
        value_fun.(r["result"])
      end)

    [value_fun.(operation_result) | internal_operation_values]
  end

  @doc """
  Send an operation to a Tezos RPC node.
  """
  @spec send_operation(
          t(),
          list(transaction()) | transaction(),
          nonempty_binary(),
          encoded_private_key(),
          offset: non_neg_integer(),
          storage_limit: non_neg_integer()
        ) ::
          {:ok, any()} | {:error, error_reason()}
  def send_operation(%Rpc{} = rpc, transactions, wallet_address, encoded_private_key, opts \\ []) do
    offset = Keyword.get(opts, :offset, 0)

    with {:ok, transactions} <- transaction_list(transactions),
         {:ok, block_head} <- get_block_at_offset(rpc, offset),
         branch = binary_part(block_head["hash"], 0, 51),
         protocol = block_head["protocol"],
         {:ok, counter} <- get_next_counter_for_account(rpc, wallet_address),
         operation = prepare_operation(transactions, wallet_address, counter, branch),
         {:ok, preapplied_operations} <-
           preapply_operation(rpc, operation, encoded_private_key, protocol),
         {:ok, operation} <- fill_operation_fee(operation, preapplied_operations, opts),
         {:ok, payload} <- forge_and_sign_operation(operation, encoded_private_key) do
      inject_operation(rpc, payload)
    end
  end

  defp transaction_list([]), do: {:error, :no_transactions}
  defp transaction_list(transactions) when is_list(transactions), do: {:ok, transactions}
  defp transaction_list(transaction) when is_map(transaction), do: {:ok, [transaction]}

  @doc """
  Sign the forged operation and returns the forged operation+signature payload to be injected.
  """
  @spec forge_and_sign_operation(operation(), encoded_private_key()) ::
          {:ok, nonempty_binary()} | {:error, ForgeOperation.error_reason()}
  def forge_and_sign_operation(operation, encoded_private_key) do
    with {:ok, forged_operation} <- ForgeOperation.operation_group(operation) do
      signature = Crypto.sign_operation(encoded_private_key, forged_operation)

      payload_signature =
        signature
        |> forge_signature()
        |> Base.encode16(case: :lower)

      signed_payload = forged_operation <> payload_signature
      {:ok, signed_payload}
    end
  end

  # A BLS or ML-DSA-44 signature follows a signature prefix tag (0xff) and its scheme tag; the
  # others are raw.
  defp forge_signature("BLsig" <> _ = signature) do
    <<255, 3>> <> Crypto.decode_signature!(signature)
  end

  defp forge_signature("mdsig" <> _ = signature) do
    <<255, 4>> <> Crypto.decode_signature!(signature)
  end

  defp forge_signature(signature) do
    Crypto.decode_signature!(signature)
  end

  @doc """
  Simulate the application of the operations with the context of the given block and return the result of each operation application.
  """
  @spec preapply_operation(t(), map(), encoded_private_key(), any()) ::
          {:ok, list()} | {:error, error_reason()}
  def preapply_operation(%Rpc{} = rpc, operation, encoded_private_key, protocol) do
    with {:ok, forged_operation} <- ForgeOperation.operation_group(operation),
         signature = Crypto.sign_operation(encoded_private_key, forged_operation),
         payload = [Map.merge(operation, %{"signature" => signature, "protocol" => protocol})],
         {:ok, preapplied_operations} <- do_preapply_operation(rpc, payload) do
      {:ok, preapplied_operations}
    end
  end

  defp do_preapply_operation(%Rpc{} = rpc, payload) do
    case post(rpc, "/blocks/head/helpers/preapply/operations", payload) do
      {:ok, [%{"contents" => preapplied_operations}]} when is_list(preapplied_operations) ->
        applied? =
          Enum.all?(
            preapplied_operations,
            &(&1["metadata"]["operation_result"]["status"] == "applied")
          )

        if applied? do
          {:ok, preapplied_operations}
        else
          {:error, {:preapply_failed, preapply_errors(preapplied_operations)}}
        end

      {:ok, result} ->
        {:error, {:unexpected_response, result}}

      err ->
        err
    end
  end

  # Collect the errors reported by a failed preapply. Internal operation errors
  # take precedence: when an operation is backtracked, its own `operation_result`
  # carries no errors and only the internal results explain the failure.
  @doc false
  @spec preapply_errors(list(preapplied_operations())) :: list()
  def preapply_errors(preapplied_operations) do
    case internal_operation_errors(preapplied_operations) do
      [] -> Enum.map(preapplied_operations, & &1["metadata"]["operation_result"]["errors"])
      errors -> errors
    end
  end

  defp internal_operation_errors(preapplied_operations) do
    Enum.flat_map(preapplied_operations, fn
      %{"metadata" => %{"internal_operation_results" => internal_operation_results}} ->
        Enum.flat_map(internal_operation_results, &List.wrap(&1["result"]["errors"]))

      _ ->
        []
    end)
  end

  @spec get_counter_for_account(t(), nonempty_binary()) ::
          {:ok, integer()} | {:error, error_reason()}
  def get_counter_for_account(%Rpc{} = rpc, address) do
    with {:ok, n} <- get(rpc, "/blocks/head/context/contracts/#{address}/counter") do
      case Integer.parse(n) do
        {parsed, ""} -> {:ok, parsed}
        _ -> {:error, {:invalid_counter, n}}
      end
    end
  end

  @spec get_next_counter_for_account(t(), nonempty_binary()) ::
          {:ok, integer()} | {:error, error_reason()}
  def get_next_counter_for_account(%Rpc{} = rpc, address) do
    with {:ok, n} <- get_counter_for_account(rpc, address) do
      {:ok, n + 1}
    end
  end

  @spec get_block(t()) :: {:ok, map()} | {:error, transport_error()}
  @spec get_block(t(), nonempty_binary()) :: {:ok, map()} | {:error, transport_error()}
  def get_block(%Rpc{} = rpc, hash \\ "head") do
    get(rpc, "/blocks/#{hash}")
  end

  @spec get_block_at_offset(t(), integer()) :: {:ok, map()} | {:error, transport_error()}
  def get_block_at_offset(%Rpc{} = rpc, offset) do
    if offset <= 0 do
      get_block(rpc)
    else
      with {:ok, head} <- get_block(rpc) do
        get(rpc, "/blocks/#{head["header"]["level"] - offset}")
      end
    end
  end

  @spec inject_operation(t(), any()) :: {:ok, any()} | {:error, transport_error()}
  def inject_operation(%Rpc{} = rpc, payload) do
    post(rpc, "/injection/operation", payload)
  end

  @spec get_balance(t(), nonempty_binary()) :: {:ok, pos_integer()} | {:error, error_reason()}
  def get_balance(%Rpc{} = rpc, address) do
    with {:ok, balance} <- get(rpc, "/blocks/head/context/contracts/#{address}/balance") do
      case Integer.parse(balance) do
        {parsed, ""} -> {:ok, parsed}
        _ -> {:error, {:invalid_balance, balance}}
      end
    end
  end

  @doc """
  Return the entrypoints of contract `address`, as the node sends them:
  `%{"entrypoints" => %{name => type}, "unreachable" => [...]}`, where each
  type is a Micheline expression. The node leaves out `"unreachable"` when it
  is empty, and lists `"default"` only if the contract annotates a branch
  `%default`.

  Returns `{:error, {:invalid_address, address}}` when `address` isn't a
  KT1, tz1, tz2, tz3, tz4 or tz5 address with a valid checksum.

  Successful results are cached, see `Tezex.Rpc.EntrypointCache`.
  """
  @spec entrypoints(t(), nonempty_binary()) ::
          {:ok, map()} | {:error, transport_error() | {:invalid_address, binary()}}
  def entrypoints(%Rpc{} = rpc, address) do
    with :ok <- check_address(address) do
      EntrypointCache.fetch({rpc.endpoint, rpc.chain_id, address}, fn ->
        get(rpc, "/blocks/head/context/contracts/#{address}/entrypoints")
      end)
    end
  end

  @doc """
  Return the parameter type of entrypoint `name` of contract `address`, as a
  Micheline expression.

  For `"default"` on a contract that has no `%default` annotation, the node
  returns the whole parameter type, so this also gives the type of a call
  without an entrypoint.

  The node answers 404 when the name is unknown, when `address` is an
  implicit account and when the contract doesn't exist. All three return
  `{:error, {:no_such_entrypoint, name}}`.

  Returns `{:error, {:invalid_address, address}}` when `address` isn't a
  KT1, tz1, tz2, tz3, tz4 or tz5 address with a valid checksum, and
  `{:error, {:invalid_entrypoint, name}}` when `name` isn't 1 to 31 bytes long
  or is `"."` or `".."`.

  Successful results are cached, see `Tezex.Rpc.EntrypointCache`.
  """
  @spec entrypoint(t(), nonempty_binary(), nonempty_binary()) ::
          {:ok, map()}
          | {:error,
             transport_error()
             | {:no_such_entrypoint, binary()}
             | {:invalid_address, binary()}
             | {:invalid_entrypoint, binary()}}
  def entrypoint(%Rpc{} = rpc, address, name) do
    with :ok <- check_address(address),
         :ok <- check_entrypoint(name) do
      EntrypointCache.fetch({rpc.endpoint, rpc.chain_id, address, name}, fn ->
        encoded_name = URI.encode(name, &URI.char_unreserved?/1)

        case get(rpc, "/blocks/head/context/contracts/#{address}/entrypoints/#{encoded_name}") do
          {:error, {:http_status, %Finch.Response{status: 404}}} ->
            {:error, {:no_such_entrypoint, name}}

          result ->
            result
        end
      end)
    end
  end

  defp check_address(address) do
    case Base58Check.decode_check(address) do
      {:ok, <<prefix::binary-size(3), _hash::binary-size(20)>>}
      when prefix in @address_prefixes ->
        :ok

      _ ->
        {:error, {:invalid_address, address}}
    end
  end

  # An entrypoint name is 1 to 31 bytes. "." and ".." would change the URL's path.
  defp check_entrypoint(name) when name in [".", ".."], do: {:error, {:invalid_entrypoint, name}}
  defp check_entrypoint(name) when byte_size(name) in 1..31, do: :ok
  defp check_entrypoint(name), do: {:error, {:invalid_entrypoint, name}}

  @spec get(Tezex.Rpc.t(), nonempty_binary()) ::
          {:ok, any()} | {:error, transport_error()}
  defp get(%Rpc{} = rpc, path) do
    url =
      URI.parse(rpc.endpoint)
      |> URI.append_path("/chains/#{rpc.chain_id}")
      |> URI.append_path(path)
      |> URI.to_string()

    Finch.build(:get, url, rpc.headers)
    |> Finch.request(Tezex.Finch, rpc.opts)
    |> case do
      {:ok, %Finch.Response{status: 200, body: body}} ->
        case Jason.decode(body) do
          {:ok, _} = ok -> ok
          {:error, e} -> {:error, {:decode, e}}
        end

      {:ok, resp} ->
        {:error, {:http_status, resp}}

      {:error, e} ->
        {:error, {:transport, e}}
    end
  end

  @spec post(Tezex.Rpc.t(), nonempty_binary(), any()) ::
          {:ok, any()} | {:error, transport_error()}
  defp post(%Rpc{} = rpc, path, body) do
    url =
      URI.parse(rpc.endpoint)

    url =
      if String.starts_with?(path, "/blocks") do
        URI.append_path(url, "/chains/#{rpc.chain_id}")
      else
        URI.append_query(url, URI.encode_query(%{"chain" => rpc.chain_id}))
      end

    url =
      url
      |> URI.append_path(path)
      |> URI.to_string()

    body = Jason.encode!(body)

    Finch.build(:post, url, rpc.headers, body)
    |> Finch.request(Tezex.Finch, rpc.opts)
    |> case do
      {:ok, %Finch.Response{status: 200, body: body}} ->
        case Jason.decode(body) do
          {:ok, _} = ok -> ok
          {:error, e} -> {:error, {:decode, e}}
        end

      {:ok, resp} ->
        {:error, {:http_status, resp}}

      {:error, e} ->
        {:error, {:transport, e}}
    end
  end

  # NOTE: Explanation: https://pytezos.baking-bad.org/tutorials/02.html#operation-group
  @spec validation_passes(nonempty_binary()) :: -1 | 0 | 1 | 2 | 3
  defp validation_passes(kind) do
    case kind do
      "failing_noop" -> -1
      "endorsement" -> 0
      "endorsement_with_slot" -> 0
      "proposals" -> 1
      "ballot" -> 1
      "seed_nonce_revelation" -> 2
      "double_endorsement_evidence" -> 2
      "double_baking_evidence" -> 2
      "activate_account" -> 2
      "reveal" -> 3
      "transaction" -> 3
      "origination" -> 3
      "delegation" -> 3
      "register_global_constant" -> 3
      "transfer_ticket" -> 3
      "smart_rollup_add_messages" -> 3
      "smart_rollup_execute_outbox_message" -> 3
      kind -> raise "unknown operation kind: #{kind}"
    end
  end
end
