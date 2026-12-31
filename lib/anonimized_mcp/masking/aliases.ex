defmodule AnonimizedMcp.Masking.Aliases do
  @moduledoc """
  Stable pseudonyms for personal values. An alias is an HMAC of the trimmed
  value under a per-source key derived from the endpoint's
  `secret_key_base`, so the same entity gets the same alias in every
  response and after a restart, with nothing extra to configure. The alias-to-value map stays in this node's memory: it lets
  agents use aliases in later queries and value checks without seeing values.
  """

  use GenServer

  @table __MODULE__

  @type entry :: %{
          type: String.t(),
          canonical: String.t(),
          variants: [String.t()],
          known: boolean()
        }

  @doc false
  def start_link(_opts), do: GenServer.start_link(__MODULE__, nil, name: __MODULE__)

  @impl true
  def init(nil) do
    :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
    {:ok, nil}
  end

  @doc """
  Returns the alias of `value` for `source`, remembering the exact raw form
  as a known value: it is returned by `known/1` and so replaces the value
  wherever it appears later in the source.
  """
  @spec alias_for(String.t(), String.t(), String.t()) :: String.t()
  def alias_for(source, type, value), do: store(source, type, value, true)

  @doc """
  Returns the alias of a value taken from a name column, remembering it so
  `lookup/2` still resolves it when agents use the alias. Only when
  `known?` is true (the value has the shape of a name) does it also become
  a known value; otherwise `known/1` leaves it out, so it never replaces
  ordinary words elsewhere. A later `alias_for/3` of the same value
  promotes it to known.
  """
  @spec alias_for_cell(String.t(), String.t(), String.t(), boolean()) :: String.t()
  def alias_for_cell(source, type, value, known?),
    do: store(source, type, value, known?)

  defp store(source, type, value, known?) do
    canonical = canonical(type, value)

    alias =
      :crypto.mac(:hmac, :sha256, key(source), type <> ":" <> canonical)
      |> Base.encode32(case: :lower, padding: false)
      |> binary_part(0, 8)
      |> then(&"#{type}_#{&1}")

    # Atomic: a new entry is inserted whole or updated in place, and
    # known only ever goes from false to true.
    if :ets.insert_new(@table, {{source, alias}, type, canonical, [value], known?}) do
      alias
    else
      [{_, _, _, variants, stored_known}] = :ets.lookup(@table, {source, alias})

      updates = []
      updates = if(value in variants, do: updates, else: [{4, [value | variants]} | updates])
      updates = if(known? and not stored_known, do: [{5, true} | updates], else: updates)

      if updates != [], do: :ets.update_element(@table, {source, alias}, updates)

      alias
    end

    alias
  end

  @doc "Resolves an alias issued for `source`."
  @spec lookup(String.t(), String.t()) :: {:ok, entry()} | :error
  def lookup(source, alias) do
    case :ets.lookup(@table, {source, alias}) do
      [{_, type, canonical, variants, known}] ->
        {:ok,
         %{
           type: type,
           canonical: canonical,
           variants: Enum.reverse(variants),
           known: known
         }}

      [] ->
        :error
    end
  end

  @doc """
  Returns `{canonical, alias, type}` for every known value aliased so far
  for `source`. Cell-only values (see `alias_for_cell/4`) are left out.
  """
  @spec known(String.t()) :: [{String.t(), String.t(), String.t()}]
  def known(source) do
    :ets.select(@table, [
      {{{source, :"$1"}, :"$2", :"$3", :"$4", true}, [], [{{:"$3", :"$1", :"$2"}}]}
    ])
  end

  @doc """
  Returns `build.(known(source))`, cached until `source` gets a new alias.
  Aliases are never removed and their canonical values never change, so
  the count of known entries identifies the known set; promoting a
  cell-only value raises that count by itself.
  """
  @spec cached(String.t(), term(), ([{String.t(), String.t(), String.t()}] -> value)) :: value
        when value: term()
  def cached(source, name, build) do
    count = :ets.select_count(@table, [{{{source, :_}, :_, :_, :_, true}, [], [true]}])

    case :ets.lookup(@table, {source, {:cached, name}}) do
      [{_, ^count, value}] ->
        value

      _ ->
        value = build.(known(source))
        :ets.insert(@table, {{source, {:cached, name}}, count, value})
        value
    end
  end

  @doc "Regex matching any alias token."
  @spec pattern() :: Regex.t()
  def pattern, do: ~r/\b[A-Z][A-Z_]*_[a-z2-7]{8}\b/u

  defp key(source) do
    secret = Application.fetch_env!(:anonimized_mcp, AnonimizedMcpWeb.Endpoint)[:secret_key_base]
    :crypto.mac(:hmac, :sha256, secret, "anonimized_mcp aliases:" <> source)
  end

  defp canonical("EMAIL", value), do: value |> String.trim() |> String.downcase()
  defp canonical(_type, value), do: String.trim(value)
end
