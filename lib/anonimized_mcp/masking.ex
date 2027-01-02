defmodule AnonimizedMcp.Masking do
  @moduledoc """
  Turns a raw query result into one that is safe to hand to an external
  agent, without knowing anything about the schema. Every text value,
  including strings inside JSON and arrays, JSON keys, IP addresses and
  search lexemes, goes through checksum-validated patterns and a local NER
  model; what they find becomes a stable alias such as `NAME_k3j7x2ab`, or
  `[secret]` for credentials. Values already aliased in this source are then
  replaced wherever else they appear, in any capitalisation and also in
  declined forms of names, so a name the model caught once stays masked
  elsewhere.

  Column-name rules need no configuration: columns, composite fields and
  JSON keys named like credentials are withheld, and dates in columns named
  like birth dates are aliased. In columns named like account numbers any
  long digit run is aliased, valid checksum or not, and in columns named
  like addresses so is every street line. Every non-blank text containing
  a letter, in columns, composite fields and JSON values named like a
  person's name part
  (`surname`, `last_name`, `firstName`, `nazwisko`) is aliased whole as a
  name, whatever the model thinks; the alias is the same one the model
  would give the value in other text. A name-column value becomes a known
  value only when it has the shape of a name (a few capitalised words, no
  placeholders); any other value — a placeholder or a whole sentence the
  lineage pulled in — is aliased in its own cell alone and never masks
  ordinary words elsewhere. Credentials still win over the name rule,
  and values an agent named by alias in this statement are matched again
  in this result only.
  With the statement's lineage the credential and birth-date rules also
  cover columns derived from such columns under another label
  (`min(birth_date)`, `coalesce(otp_secret, '')`, `birth_date AS dob`):
  their text is withheld, their dates aliased, and their numbers, booleans
  and other dates kept, since counts and checks are what debugging needs.
  The name, account and address rules follow lineage the same way, but a
  lineage that could not be traced never makes a column a name column.
  """

  alias AnonimizedMcp.Masking.{Aliases, FirstNames, Lineage, Ner, Patterns}

  @secret "[secret]"
  @secret_name ~r/password|passwd|secret|token|api_?key|private_key|credential|encryption_key|^iv$|_iv$|otp|signature|session_key|cookie/
  @birth_name ~r/birth/
  @account_name ~r/iban|bban|nrb|account_number|account_no|bank_account|rachun/
  @address_name ~r/(?<!email_)(?<!ip_)(?<!mac_)address|street|adres|ulica/
  # A person's name part, as a whole word on the right. The distinctive
  # forms (surname, the two-word names, nazwisko) need no boundary on
  # either side: lineage lower-cases camelCase (`familyNameNormalized`
  # arrives as `familynamenormalized`), so a glued prefix or suffix is
  # fine; plurals count too, and `surnames_count` matching is harmless
  # because numbers are never aliased by the name rule.
  # `imie`/`imię`/`imiona`/`fname`/`lname` keep both boundaries
  # (`imiennik` stays out), and plain `name` is left out: it also holds
  # file, company and user names.
  @name_name ~r/(?:(?<![\p{L}\p{N}])(?:imiona|imię|imie|fname|lname)(?![\p{L}\p{N}])|(?:surnames?|last_?names?|first_?names?|given_?names?|family_?names?|middle_?names?|maiden_?names?|nazwisk(?:a|o)))/u

  # Words that may start a name without a capital, and placeholder words
  # that keep a name-column value from becoming a known value.
  @particles ~w(van von der den de la da di del al el bin ibn ter ten dei della dos das zu zum zur)
  @placeholders ~w(test brak n/a na - x none unknown null nieznane nieznany nieznana nie podano dane danych)

  # In account columns any long digit run is an account number, also one
  # whose checksum fails because of a typo or an extraction error.
  @account_number ~r/(?<![\p{L}\p{N}])(?:[A-Z]{2} ?)?\d[\d \-]{8,}\d(?!\p{N})/u

  # In address columns a word followed by a house number is a street line
  # (Długa 12/3); postal codes start with digits and stay.
  @street ~r/(?<![\p{L}\p{N}_])\p{L}[\p{L}\p{M}.'\- ]*\p{L}\.?\s+\d{1,4}[a-zA-Z]?(?:\s*\/\s*\d{1,4}[a-zA-Z]?)?(?![\p{N}-])/u

  # Record ids and timestamps are what debugging joins on; the model
  # sometimes takes them for account numbers.
  @record_id ~r/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}(?::?\d{2})?)?/i

  # Names of job workers and exceptions (MyApp.Billing.SyncWorker,
  # Oban.PerformError, Postgrex.Error), whose words the model takes for names
  # and companies.
  # Only the suffix tells them from dotted names (Jan.Kowalski.PDF).
  @module_path ~r/(?<![\p{L}\p{N}_.])(?:[A-Z][A-Za-z0-9_]+\.)+(?:[A-Z][A-Za-z0-9_]*)?(?:Worker|Job|Error|Exception)(?![\p{L}\p{N}_])/

  # Dates written out in text, as derived birth dates arrive after a cast.
  @date ~r/(?<!\d)(?:\d{4}[-.\/]\d{1,2}[-.\/]\d{1,2}|\d{1,2}[-.\/]\d{1,2}[-.\/]\d{4})(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}(?::?\d{2})?)?)?(?!\d)/
  @dates [Date, NaiveDateTime, DateTime]

  # One alternation of every known name outgrows PCRE's pattern size limit
  # at a few thousand names, so name regexes are compiled in chunks.
  # Stems are almost whole words, so their chunks are smaller.
  @chunk 500
  @stem_chunk 100

  # Short names (Kot, Ewa) only match with Polish case endings, as whole
  # words, and only for names of people, so common words they prefix stay.
  @masculine_endings ~w(a u owi em iem ie owie ów om ami ach y i)
  @feminine_endings ~w(y i ie ę ą o u)
  @softened %{"t" => "cie", "d" => "dzie", "r" => "rze", "ł" => "le"}
  @not_short_names ~w(pan pani pana panu dr mgr inż prof ks ul al the and van von der den del mr mrs ms sir may june july mark will bill rose)

  # Capitals that label identifiers and amounts rather than name anyone.
  @labels ~w(NIP REGON PESEL KRS IBAN NRB BIC SWIFT VAT KSEF EIN SSN TIN PLN EUR USD GBP CHF FV ID PL OK)

  @doc """
  Masks `rows`; `names` are the column names and `types` the Postgrex result
  types. Options: `:lineage`, the names each column may derive from
  (`Lineage.columns/2`); `:fields`, the field tree of each column
  (`Composites.fields/3`), for composite values; and `:local_values`, the
  `{value, alias}` pairs an agent named by alias in this statement, matched
  again in this result only (short name cells of the result join them).
  """
  @spec mask(String.t(), [String.t()], list(), [list()], keyword()) :: [list()]
  def mask(source, names, types, rows, opts \\ []) do
    lineage = Keyword.get_lazy(opts, :lineage, fn -> Enum.map(names, fn _ -> [] end) end)
    fields = Keyword.get_lazy(opts, :fields, fn -> Enum.map(names, fn _ -> nil end) end)
    kinds = Enum.zip_with([names, types, lineage, fields], &column_kind/1)
    rows = Enum.map(rows, fn row -> Enum.zip_with(row, kinds, &cell(source, &1, &2)) end)

    # Name cells are registered (cell-only unless name-shaped) before the
    # masker reads the known values, so a surname the model misses is
    # still masked in the other columns of this same result.
    Enum.each(rows, fn row -> Enum.each(row, &register_name_cells(source, &1)) end)

    local_values =
      Keyword.get(opts, :local_values, []) ++
        Enum.flat_map(rows, &local_name_cells(source, &1))

    texts = rows |> Enum.flat_map(fn row -> Enum.flat_map(row, &texts/1) end) |> Enum.uniq()
    masker = masker(source, texts, local_values)
    Enum.map(rows, fn row -> Enum.map(row, &apply_masker(masker, &1)) end)
  end

  @doc """
  Masks one piece of free text, such as a database error message. Option
  `:local_values` holds `{value, alias}` pairs bound in the statement the
  error came from, whose values the message may quote.
  """
  @spec scrub(String.t(), String.t(), keyword()) :: String.t()
  def scrub(source, text, opts \\ []),
    do:
      source
      |> masker([text], Keyword.get(opts, :local_values, []))
      |> apply_masker({:text, text})

  # A column whose lineage is unknown may hide a credential or a birth date;
  # the account and address rules only follow lineage that names them.
  defp column_kind([name, type, lineage, field]) do
    withheld =
      for {rule, regex} <- [secret: @secret_name, birthdate: @birth_name],
          Enum.any?(lineage, &(&1 == Lineage.unknown() or named?(regex, &1))),
          do: rule

    aliased =
      for {rule, regex} <- [account: @account_name, address: @address_name, name: @name_name],
          named?(regex, name) or
            Enum.any?(lineage, &(&1 != Lineage.unknown() and named?(regex, &1))),
          do: rule

    rules = withheld ++ aliased

    cond do
      named?(@secret_name, name) -> :secret
      named?(@birth_name, name) -> :birthdate
      field == :uuid or match?({Postgrex.Extensions.UUID, _}, type) -> :uuid
      composite?(field) -> {:fields, field}
      true -> {:plain, rules}
    end
  end

  defp composite?({:record, _fields}), do: true
  defp composite?({:array, elem}), do: composite?(elem)
  defp composite?(_field), do: false

  # Cells become a tree of leaves that need detection (`{:text, string}`,
  # `{:lexeme, word}`, `{:number, integer}`, `{:map, pairs}`) and plain
  # values, which are returned as they are. Nothing here may raise: an
  # exception message would carry the raw cell into the logs.
  defp cell(_source, nil, _kind), do: nil
  defp cell(_source, _value, :secret), do: @secret
  defp cell(_source, value, :uuid), do: uuid(value)
  defp cell(source, value, :birthdate), do: birth(source, value)
  defp cell(source, value, {:fields, field}), do: fields(source, value, field)
  defp cell(source, value, {:plain, rules}), do: value |> leaf() |> apply_rules(source, rules)

  defp uuid(nil), do: nil
  defp uuid(list) when is_list(list), do: Enum.map(list, &uuid/1)

  defp uuid(value) do
    case Ecto.UUID.load(value) do
      {:ok, uuid} -> uuid
      :error -> leaf(value)
    end
  end

  # A birth-named column aliases its scalars whole; inside JSON only the
  # dates are aliased and the rest is detected as usual.
  defp birth(_source, nil), do: nil
  defp birth(source, list) when is_list(list), do: Enum.map(list, &birth(source, &1))
  defp birth(source, tuple) when is_tuple(tuple), do: birth(source, Tuple.to_list(tuple))

  defp birth(source, %{} = map) when not is_struct(map),
    do: map |> leaf() |> apply_rules(source, [:birthdate])

  defp birth(_source, value), do: {:alias, "BIRTHDATE", string(value)}

  defp fields(_source, nil, _field), do: nil

  defp fields(source, list, {:array, elem}) when is_list(list),
    do: Enum.map(list, &fields(source, &1, elem))

  defp fields(source, tuple, {:record, named})
       when is_tuple(tuple) and tuple_size(tuple) == length(named) do
    Enum.zip_with(Tuple.to_list(tuple), named, fn
      value, {nil, field} ->
        kind = if composite?(field), do: {:fields, field}, else: {:plain, [:secret, :birthdate]}
        cell(source, value, kind)

      value, {name, field} ->
        cell(source, value, column_kind([name, nil, [], field]))
    end)
  end

  defp fields(source, value, _field),
    do: value |> leaf() |> apply_rules(source, [:secret, :birthdate])

  defp leaf(nil), do: nil
  defp leaf(list) when is_list(list), do: Enum.map(list, &leaf/1)

  # Composite types, such as money_with_currency, arrive as tuples.
  defp leaf(tuple) when is_tuple(tuple), do: tuple |> Tuple.to_list() |> leaf()
  defp leaf(value) when is_binary(value), do: text(value)

  # Keys are detected too: per-person maps key on e-mails and names.
  defp leaf(%{} = map) when not is_struct(map) do
    {:map,
     Enum.map(map, fn
       {key, nil} ->
         {text(key), nil}

       {key, value} ->
         cond do
           named?(@secret_name, key) -> {text(key), @secret}
           named?(@birth_name, key) -> {text(key), leaf(value)}
           named?(@name_name, key) -> {text(key), value |> leaf() |> name_value()}
           true -> {text(key), leaf(value)}
         end
     end)}
  end

  # Long numbers can be PESELs, NIPs or phone numbers stored as integers.
  defp leaf(value) when is_integer(value) and abs(value) >= 100_000_000,
    do: {:number, value}

  defp leaf(%Postgrex.INET{address: address, netmask: netmask}) do
    case :inet.ntoa(address) do
      {:error, _} -> {:text, inspect(address)}
      ip -> {:text, "#{ip}#{if netmask, do: "/#{netmask}"}"}
    end
  end

  defp leaf(%Postgrex.Lexeme{word: word}) when is_binary(word), do: {:lexeme, word}

  defp leaf(%Decimal{} = d) do
    number = Decimal.to_string(d, :normal)

    if Decimal.integer?(d) and Decimal.compare(Decimal.abs(d), 100_000_000) != :lt,
      do: {:text, number},
      else: number
  end

  defp leaf(%mod{} = value) when mod in [Time | @dates], do: value
  defp leaf(%_{} = value), do: text(string(value))
  defp leaf(value), do: value

  # A name-shaped key of a map the name rule covers (a surname column
  # holding json_object_agg output) is aliased like a name value.
  defp name_key({kind, key} = leaf) when kind in [:text, :lexeme] and is_binary(key) do
    if(name_shaped?(key), do: {:alias, "NAME", key}, else: leaf)
  end

  defp name_key(leaf), do: leaf

  # The value under a name-named JSON key is a name whole, strings nested
  # in it included; blanks, no-letter texts (numbers or dates arriving as
  # text), numbers, booleans, dates and uuids stay on the normal path.
  # A value the patterns recognise as a secret is withheld instead.
  defp name_value({kind, text}) when kind in [:text, :lexeme] and is_binary(text) do
    cond do
      String.trim(text) == "" or record_shaped?(text) or
          not Regex.match?(~r/\p{L}/u, text) ->
        {kind, text}

      byte_size(String.trim(text)) > 4096 ->
        @secret

      secret_shaped?(text) ->
        @secret

      true ->
        {:alias, "NAME", text}
    end
  end

  defp name_value({:map, pairs}),
    do: {:map, Enum.map(pairs, fn {key, value} -> {name_key(key), name_value(value)} end)}

  defp name_value(list) when is_list(list), do: Enum.map(list, &name_value/1)
  defp name_value(value), do: value

  # Bounded: the patterns are not meant for cell-sized dumps, and a
  # credential shape is never that long.
  defp secret_shaped?(text) do
    trimmed = String.trim(text)
    byte_size(trimmed) <= 4096 and Enum.any?(Patterns.spans(trimmed), &(elem(&1, 2) == :secret))
  end

  # Uuids and timestamps stay readable also as text, as in plain columns.
  defp record_shaped?(text) do
    trimmed = String.trim(text)

    case Regex.run(@record_id, trimmed) do
      [found] -> byte_size(found) == byte_size(trimmed)
      _other -> false
    end
  end

  defp text(value) when is_binary(value) do
    if String.valid?(value), do: {:text, value}, else: "<#{byte_size(value)} bytes>"
  end

  defp text(value), do: value

  defp string(value) when is_binary(value), do: value
  defp string(%Decimal{} = d), do: Decimal.to_string(d, :normal)

  defp string(value) do
    if String.Chars.impl_for(value) && not is_list(value),
      do: to_string(value),
      else: inspect(value)
  end

  # Applies the column-name rules found by `column_kind/1`.
  defp apply_rules(leaves, _source, []), do: leaves

  defp apply_rules(list, source, rules) when is_list(list),
    do: Enum.map(list, &apply_rules(&1, source, rules))

  defp apply_rules({:map, pairs}, source, rules) do
    {:map,
     Enum.map(pairs, fn {key, value} ->
       key = if(:name in rules and :birthdate not in rules, do: name_key(key), else: key)
       {key, apply_rules(value, source, rules)}
     end)}
  end

  # A secret rule beats a name alias already built inside the same value
  # (a credential column holding JSON with a surname key).
  defp apply_rules({:alias, "NAME", _value} = alias, _source, rules) do
    if(:secret in rules, do: @secret, else: alias)
  end

  defp apply_rules({kind, value} = leaf, source, rules) when kind in [:text, :lexeme, :number] do
    cond do
      :secret in rules -> @secret
      kind == :text -> rules_text(source, value, rules)
      kind == :lexeme and :birthdate in rules -> leaf
      kind == :lexeme and :name in rules -> name_value(leaf)
      kind == :number and :account in rules -> {:alias, "IBAN", Integer.to_string(value)}
      true -> leaf
    end
  end

  defp apply_rules(%mod{} = date, _source, rules) when mod in @dates do
    if :birthdate in rules, do: {:alias, "BIRTHDATE", to_string(date)}, else: date
  end

  defp apply_rules(value, _source, _rules), do: value

  # Credentials are handled before this point; birth dates win over the
  # name rule, which wins over the account and address rules.
  defp rules_text(source, text, rules) do
    if :name in rules and :birthdate not in rules do
      # A text the name rule leaves alone (no letter, a record id) still
      # goes through the account and address rules of the column.
      case name_value({:text, text}) do
        {:text, ^text} -> other_rules_text(source, text, rules)
        named -> named
      end
    else
      other_rules_text(source, text, rules)
    end
  end

  defp other_rules_text(source, text, rules) do
    text = if :account in rules, do: account_text(source, text), else: text
    text = if :address in rules, do: alias_all(source, text, @street, "ADDRESS"), else: text
    if :birthdate in rules, do: birth_text(source, text), else: {:text, text}
  end

  # In an account column any long digit run is an account number, except
  # a run that overlaps a KSeF number: that number is left whole for the
  # usual detection, which aliases it as KSEF (rewriting it here first
  # would let the alias glue itself to the surrounding text).
  defp account_text(source, text) do
    ksefs =
      for {s, l, "KSEF"} <- Patterns.spans(text), do: {s, l}

    text
    |> account_matches(ksefs)
    |> Enum.sort(:desc)
    |> Enum.reduce(text, fn {start, len, found}, acc ->
      binary_part(acc, 0, start) <>
        Aliases.alias_for(source, "IBAN", found) <>
        binary_part(acc, start + len, byte_size(acc) - start - len)
    end)
  end

  # Scan the stretches between KSeF numbers: a digit run next to a
  # number is still an account number, and the segments keep this
  # linear in the number of KSeF numbers instead of rescanning them
  # for every match.
  defp account_matches(text, ksefs) do
    text
    |> account_segments(ksefs)
    |> Enum.flat_map(fn {offset, segment} ->
      for [{start, len}] <- Regex.scan(@account_number, segment, return: :index),
          found = binary_part(segment, start, len),
          found |> String.replace(~r/\D/, "") |> byte_size() >= 10,
          do: {offset + start, len, found}
    end)
  end

  defp account_segments(text, ksefs) do
    {segments, pos} =
      Enum.reduce(ksefs, {[], 0}, fn {ks, kl}, {segments, pos} ->
        segment = if ks > pos, do: [{pos, binary_part(text, pos, ks - pos)}], else: []
        {segment ++ segments, ks + kl}
      end)

    tail =
      if byte_size(text) > pos,
        do: [{pos, binary_part(text, pos, byte_size(text) - pos)}],
        else: []

    Enum.reverse(tail ++ segments)
  end

  defp alias_all(source, text, regex, type),
    do: Regex.replace(regex, text, &Aliases.alias_for(source, type, &1))

  defp birth_text(source, text) do
    if text =~ @date and text |> String.replace(@date, "") |> String.trim() == "",
      do: {:alias, "BIRTHDATE", text},
      else: {:text, alias_all(source, text, @date, "BIRTHDATE")}
  end

  defp named?(regex, name),
    do: Regex.match?(regex, name |> to_string() |> Macro.underscore() |> String.downcase())

  defp register_name_cells(source, {:alias, "NAME", value}),
    do: Aliases.alias_for_cell(source, "NAME", value, name_shaped?(value))

  defp register_name_cells(source, {:map, pairs}) do
    Enum.each(pairs, fn {key, value} ->
      register_name_cells(source, key)
      register_name_cells(source, value)
    end)
  end

  defp register_name_cells(source, list) when is_list(list),
    do: Enum.each(list, &register_name_cells(source, &1))

  defp register_name_cells(_source, _leaf), do: :ok

  # Name-shaped name cells also hold for this result only, so even a
  # two-letter surname (`NG`) is replaced in the other columns here,
  # though it matches no known-value rule (`known_matchers/1`).
  # A one-letter cell is masked in its own cell only; values substituted
  # for aliases (`:local_values`) stay local at any length.
  defp local_name_cells(source, {:alias, "NAME", value}) do
    if name_shaped?(value) and String.length(String.trim(value)) > 1 do
      [{String.trim(value), Aliases.alias_for_cell(source, "NAME", value, true)}]
    else
      []
    end
  end

  defp local_name_cells(source, {:map, pairs}),
    do:
      Enum.flat_map(pairs, fn {key, value} ->
        local_name_cells(source, key) ++ local_name_cells(source, value)
      end)

  defp local_name_cells(source, list) when is_list(list),
    do: Enum.flat_map(list, &local_name_cells(source, &1))

  defp local_name_cells(_source, _leaf), do: []

  # The shape of a name: one to four words of letters, marks, apostrophes,
  # hyphens and dots, each starting with a capital except particles, and no
  # placeholder word. Anything else from a name column (a sentence pulled
  # in by lineage, a placeholder) stays a cell-only alias.
  defp name_shaped?(value) do
    trimmed = String.trim(value)
    words = String.split(trimmed, ~r/[\s-]+/u, trim: true)

    trimmed != "" and byte_size(trimmed) <= 100 and length(words) in 1..4 and
      Regex.match?(~r/^[\p{L}\p{M}'’.\s-]+$/u, trimmed) and
      Enum.all?(words, fn word ->
        String.match?(word, ~r/^\p{Lu}/u) or String.downcase(word) in @particles
      end) and
      Enum.all?(words, fn word -> String.downcase(word) not in @placeholders end)
  end

  defp texts({:text, text}), do: [text]
  defp texts({:lexeme, word}), do: [word]
  defp texts({:number, number}), do: [Integer.to_string(number)]

  defp texts({:map, pairs}),
    do: Enum.flat_map(pairs, fn {key, value} -> texts(key) ++ texts(value) end)

  defp texts(list) when is_list(list), do: Enum.flat_map(list, &texts/1)
  defp texts(_value), do: []

  # Detects every text once, registers the aliases, then builds the
  # replacement of each text from what was detected plus the values already
  # known in this source.
  defp masker(source, texts, local_values) do
    detected = texts |> Enum.zip(spans(texts)) |> Map.new()

    for {text, spans} <- detected,
        {start, len, type} <- spans,
        is_binary(type),
        do: Aliases.alias_for(source, type, binary_part(text, start, len))

    source
    |> Aliases.cached(:masker, &known_matchers/1)
    |> Map.merge(%{source: source, detected: detected, local: local_matchers(local_values)})
  end

  # Values that hold for this result only (see `:local_values` in `mask/5`):
  # under four characters they match exactly and case-sensitively, longer
  # ones in any case, always as whole words, at any length.
  defp local_matchers(pairs) do
    pairs =
      pairs
      |> Enum.filter(fn {value, _alias} -> is_binary(value) and String.trim(value) != "" end)
      |> Enum.map(fn {value, alias} -> {String.trim(value), alias} end)
      |> Enum.uniq()

    short = for {value, alias} <- pairs, String.length(value) < 4, do: {value, alias}
    long = for {value, alias} <- pairs, String.length(value) >= 4, do: {value, alias}

    %{
      short: Map.new(short),
      short_pattern: pattern(Map.keys(Map.new(short))),
      long: Enum.group_by(long, fn {value, _alias} -> String.downcase(value) end),
      long_pattern: pattern(Enum.map(long, fn {value, _alias} -> String.downcase(value) end)),
      long_cased_pattern: pattern(Enum.map(long, &elem(&1, 0)))
    }
  end

  # Among values differing only by case, the exact spelling wins.
  defp pick_local_alias(candidates, found) do
    case List.keyfind(candidates, found, 0) do
      {_, alias} -> alias
      nil -> candidates |> hd() |> elem(1)
    end
  end

  defp pattern([]), do: nil
  defp pattern(keys), do: :binary.compile_pattern(Enum.uniq(keys))

  defp local_spans(%{local: %{short_pattern: nil, long_pattern: nil}}, _text), do: []

  defp local_spans(%{local: local}, text) do
    short =
      if local.short_pattern do
        for {start, len} <- :binary.matches(text, local.short_pattern),
            found = binary_part(text, start, len),
            bounded?(text, start, len),
            do: {start, len, {:alias, Map.fetch!(local.short, found)}}
      else
        []
      end

    long =
      if local.long_pattern do
        folded = String.downcase(text)

        if byte_size(folded) == byte_size(text) do
          for {start, len} <- :binary.matches(folded, local.long_pattern),
              key = binary_part(folded, start, len),
              found = binary_part(text, start, len),
              String.downcase(found) == key,
              bounded?(text, start, len),
              do: {start, len, {:alias, pick_local_alias(Map.fetch!(local.long, key), found)}}
        else
          for {start, len} <- :binary.matches(text, local.long_cased_pattern),
              found = binary_part(text, start, len),
              bounded?(text, start, len),
              do:
                {start, len,
                 {:alias, pick_local_alias(Map.fetch!(local.long, String.downcase(found)), found)}}
        end
      else
        []
      end

    short ++ long
  end

  defp known_matchers(known) do
    # A one-word address is a place name, which stays readable elsewhere,
    # and a lower-case word found once in a file name or slug is more often
    # a common word elsewhere.
    exact =
      for {canonical, alias, type} <- known,
          byte_size(canonical) >= 4,
          not (type == "ADDRESS" and String.match?(canonical, ~r/^\p{L}+$/u)),
          not String.match?(canonical, ~r/^\p{Ll}+$/u),
          do: {canonical, alias}

    folded = Enum.group_by(exact, fn {canonical, _} -> String.downcase(canonical) end)

    bounded =
      for {canonical, _, "ADDRESS"} <- known, into: MapSet.new(), do: String.downcase(canonical)

    words =
      for {canonical, _, type} <- known,
          type in ["NAME", "COMPANY"],
          word <- String.split(canonical, ~r/[\s,.]+/u),
          byte_size(word) <= 64,
          uniq: true,
          do: {word, type}

    stems =
      for {word, _} <- words,
          String.length(word) >= 5,
          uniq: true,
          do: String.slice(word, 0..-2//1)

    short =
      for {word, "NAME"} <- words,
          String.match?(word, ~r/^\p{Lu}\p{Ll}{2,3}$/u),
          String.downcase(word) not in @not_short_names,
          uniq: true,
          do: short_forms(word)

    %{
      exact: folded,
      cased: Map.new(exact),
      bounded: bounded,
      matcher: if(folded != %{}, do: :binary.compile_pattern(Map.keys(folded))),
      cased_matcher: if(exact != [], do: :binary.compile_pattern(Map.keys(Map.new(exact)))),
      stem_set: MapSet.new(stems),
      stems: stems |> Enum.map(&Regex.escape/1) |> chunks("\\w*", @stem_chunk),
      short: chunks(short, "\\b")
    }
  end

  # Kot: Kota, Kotowi, Kotem, Kocie; Ewa: Ewy, Ewie, Ewę.
  defp short_forms(word) do
    {stem, endings} =
      if String.ends_with?(word, "a"),
        do: {String.slice(word, 0..-2//1), ["a" | @feminine_endings]},
        else: {word, ["" | @masculine_endings]}

    softened =
      case Map.fetch(@softened, String.last(word)) do
        {:ok, ending} -> ["|", Regex.escape(String.slice(word, 0..-2//1) <> ending)]
        :error -> []
      end

    IO.iodata_to_binary([Regex.escape(stem), "(?:", Enum.join(endings, "|"), ")" | softened])
  end

  defp chunks(alternatives, suffix, chunk_size \\ @chunk) do
    alternatives
    |> Enum.chunk_every(chunk_size)
    |> Enum.map(&Regex.compile!("\\b(?:#{Enum.join(&1, "|")})#{suffix}", "iu"))
  end

  @doc """
  Returns what patterns and the model detect in each text, as byte-offset
  spans with an alias type or `:secret`. Overlapping detections are merged
  into one span typed by the pattern, so a match neither finds whole on its
  own (`001-611-224-9658x469`) is still masked whole.
  """
  @spec spans([String.t()]) :: [[{non_neg_integer(), pos_integer(), String.t() | :secret}]]
  def spans(texts) do
    prose = Enum.filter(texts, &(String.match?(&1, ~r/\p{L}/u) and not code?(&1)))

    model = Enum.map(prose, &model_case/1)

    # Words in capitals inside lower-case text ("odbiór: KOZŁOWSKA") get a
    # second pass with those words in title case. Only what it finds on
    # them counts, so the changed context cannot add detections elsewhere.
    tokens =
      for {text, shown} <- Enum.zip(prose, model),
          shown == text,
          {titled, words} = token_case(text),
          words != [],
          do: {text, titled, words}

    second =
      Enum.zip_with(tokens, tokens |> Enum.map(&elem(&1, 1)) |> Ner.spans(), fn
        {text, _titled, words}, spans ->
          {text, Enum.filter(spans, fn {s, l, _} -> overlaps?({s, l}, words) end)}
      end)

    names =
      Enum.reduce(second, prose |> Enum.zip(Ner.spans(model)) |> Map.new(), fn
        {text, spans}, acc -> Map.update!(acc, text, &(&1 ++ spans))
      end)

    Enum.map(texts, fn text ->
      names = outside_technical(text, Map.get(names, text, []))
      merge(Patterns.spans(text) ++ names ++ FirstNames.spans(text))
    end)
  end

  # A lone word of up to three capitals or lower-case letters is a code
  # (ZAR, PL, vat), which the model can take for a name or company; patterns
  # still look at it. Lower-case first names (jan, ala) are left to the model.
  defp code?(text) do
    String.match?(text, ~r/^\s*\p{Lu}{1,3}\s*$/u) or
      (String.match?(text, ~r/^\s*\p{Ll}{1,3}\s*$/u) and
         not FirstNames.registered?(String.trim(text)))
  end

  # The model relies on capitals, so text written in capitals only
  # ("JAN KOWALSKI") is shown to it in title case. Offsets must not move, so
  # this only happens when the byte size stays the same.
  defp model_case(text) do
    titled = Regex.replace(~r/\p{L}+/u, text, &String.capitalize/1)

    if not String.match?(text, ~r/\p{Ll}/u) and byte_size(titled) == byte_size(text),
      do: titled,
      else: text
  end

  # Words joined to digits, dashes or slashes are parts of identifiers
  # (FV/12/2026, INV-2026-1), and labels of identifiers stay in capitals:
  # in title case the model takes "Nip" for a name.
  defp token_case(text) do
    words =
      for [{start, len}] <-
            Regex.scan(~r/(?<![\p{L}\p{N}_\/-])\p{Lu}{2,}(?![\p{L}\p{N}_\/-])/u, text,
              return: :index
            ),
          word = binary_part(text, start, len),
          titled = String.capitalize(word),
          word not in @labels and byte_size(titled) == len,
          do: {start, len, titled}

    titled =
      Enum.reduce(words, text, fn {start, len, word}, acc ->
        binary_part(acc, 0, start) <>
          word <> binary_part(acc, start + len, byte_size(acc) - start - len)
      end)

    {titled, Enum.map(words, fn {start, len, _} -> {start, len} end)}
  end

  defp overlaps?({start, len}, ranges),
    do: Enum.any?(ranges, fn {s, l} -> start < s + l and s < start + len end)

  defp merge(spans) do
    spans
    |> Enum.reduce([], fn {start, len, type}, merged ->
      {overlapping, rest} =
        Enum.split_with(merged, fn {s, l, _} -> start < s + l and s < start + len end)

      Enum.reduce(overlapping, [{start, len, type}], fn {s, l, t}, [{ms, ml, _}] ->
        stop = max(s + l, ms + ml)
        [{min(s, ms), stop - min(s, ms), t}]
      end) ++ rest
    end)
    |> Enum.sort()
  end

  defp outside_technical(text, spans) do
    protected =
      Enum.map(
        Regex.scan(@record_id, text, return: :index) ++
          Regex.scan(@module_path, text, return: :index),
        &hd/1
      )

    Enum.reject(spans, fn {s, l, _} ->
      Enum.any?(protected, fn {ps, pl} -> s >= ps and s + l <= ps + pl end)
    end)
  end

  defp apply_masker(masker, {:text, text}), do: replace(masker, text, false)

  # Postgres lower-cases lexemes, so known values match them in any case.
  defp apply_masker(masker, {:lexeme, word}), do: replace(masker, word, true)

  defp apply_masker(masker, {:alias, "NAME", value}),
    do: Aliases.alias_for_cell(masker.source, "NAME", value, name_shaped?(value))

  defp apply_masker(masker, {:alias, type, value}),
    do: Aliases.alias_for(masker.source, type, value)

  defp apply_masker(masker, {:number, number}) do
    text = Integer.to_string(number)

    case replace(masker, text, false) do
      ^text -> number
      masked -> masked
    end
  end

  defp apply_masker(masker, {:map, pairs}) do
    Map.new(pairs, fn {key, value} ->
      {apply_masker(masker, key), apply_masker(masker, value)}
    end)
  end

  defp apply_masker(masker, list) when is_list(list),
    do: Enum.map(list, &apply_masker(masker, &1))

  defp apply_masker(_masker, value), do: value

  defp replace(masker, text, any_case?) do
    known =
      masker
      |> known_spans(text, any_case?)
      |> then(&outside_technical(text, &1))
      |> reject_alias_overlaps(masker.source, text)

    detected = Map.fetch!(masker.detected, text) ++ known

    (drop_local_spans(local_spans(masker, text), detected, masker.source, text) ++ detected)
    |> non_overlapping()
    |> Enum.sort(:desc)
    |> Enum.reduce(text, fn {start, len, type}, acc ->
      replacement =
        case type do
          :secret -> @secret
          {:alias, alias} -> alias
          type -> Aliases.alias_for(masker.source, type, binary_part(acc, start, len))
        end

      binary_part(acc, 0, start) <>
        replacement <> binary_part(acc, start + len, byte_size(acc) - start - len)
    end)
  end

  # A local span loses to a wider detected or known span overlapping it,
  # and to any `:secret` span it overlaps; a local match inside an alias
  # token is dropped whole, so `IBAN_...` keeps its prefix.
  # Known values match inside alias tokens too (`IBAN` inside
  # `IBAN_...`), so their spans there are dropped as well.
  defp reject_alias_overlaps(spans, source, text) do
    aliases = alias_spans(source, text)

    Enum.reject(spans, fn {start, len, _} ->
      Enum.any?(aliases, fn {s, l} -> start < s + l and s < start + len end)
    end)
  end

  # Only tokens issued in this source: raw text can have the same shape
  # (`KOWALSKI_umowapdf`).
  defp alias_spans(source, text) do
    for [{start, len}] <- Regex.scan(Aliases.pattern(), text, return: :index),
        match?({:ok, _}, Aliases.lookup(source, binary_part(text, start, len))),
        do: {start, len}
  end

  defp drop_local_spans(locals, detected, source, text) do
    aliases = alias_spans(source, text)

    Enum.reject(locals, fn {start, len, _} ->
      in_alias? =
        Enum.any?(aliases, fn {s, l} -> start < s + l and s < start + len end)

      overlaps_wider? =
        Enum.any?(detected, fn {s, l, type} ->
          (type == :secret or l > len) and start < s + l and s < start + len
        end)

      in_alias? or overlaps_wider?
    end)
  end

  @doc false
  # Spans of values already aliased in `source`; the benchmark reads them.
  @spec known_spans(String.t(), String.t()) :: [{non_neg_integer(), pos_integer(), term()}]
  def known_spans(source, text),
    do: source |> Aliases.cached(:masker, &known_matchers/1) |> known_spans(text, false)

  # Exact values, stems of long name words and declined short names. A
  # known value matches in another capitalisation only where it starts with
  # a capital, as names do, so a known "Maja" leaves "17 maja" alone.
  defp known_spans(masker, text, any_case?) do
    names =
      for regex <- masker.stems ++ masker.short,
          [{start, len}] <- Regex.scan(regex, text, return: :index),
          found = binary_part(text, start, len),
          any_case? or capitalized?(found) or stem_of?(masker.stem_set, found),
          do: {start, len, "NAME"}

    exact_spans(masker, text, any_case?) ++ names
  end

  defp exact_spans(%{matcher: nil}, _text, _any_case?), do: []

  defp exact_spans(masker, text, any_case?) do
    folded = String.downcase(text)

    if byte_size(folded) == byte_size(text) do
      for {start, len} <- :binary.matches(folded, masker.matcher),
          key = binary_part(folded, start, len),
          found = binary_part(text, start, len),
          String.downcase(found) == key,
          whole_word?(masker, key, text, start, len),
          alias = pick(Map.fetch!(masker.exact, key), found, any_case?),
          alias != nil,
          do: {start, len, {:alias, alias}}
    else
      for {start, len} <- :binary.matches(text, masker.cased_matcher),
          found = binary_part(text, start, len),
          whole_word?(masker, String.downcase(found), text, start, len),
          do: {start, len, {:alias, Map.fetch!(masker.cased, found)}}
    end
  end

  # Long names also match glued to other words, as bank transfers write
  # them (JANKOWALSKI); short values and addresses only as whole words, so a
  # known "Inka" or "San Francisco, Ca" leaves "INKASO" and "California"
  # alone.
  defp whole_word?(masker, key, text, start, len) do
    (len >= 6 and key not in masker.bounded) or bounded?(text, start, len)
  end

  defp bounded?(text, start, len) do
    not Regex.match?(~r/\p{L}\z/u, binary_part(text, 0, start)) and
      not Regex.match?(~r/^\p{L}/u, binary_part(text, start + len, byte_size(text) - start - len))
  end

  # Lower-case forms of a known single word stay: they are more often a
  # common word than the name.
  defp pick(candidates, found, any_case?) do
    case List.keyfind(candidates, found, 0) do
      {_, alias} ->
        alias

      nil ->
        {canonical, alias} = hd(candidates)

        if any_case? or capitalized?(found) or not String.match?(canonical, ~r/^\p{L}+$/u),
          do: alias
    end
  end

  defp capitalized?(text), do: String.match?(text, ~r/^\p{Lu}/u)

  # Stems still match their own case: a lower-case company word
  # ("budowlana") keeps matching its lower-case forms.
  defp stem_of?(stems, found) do
    length = String.length(found)
    length >= 4 and Enum.any?(4..length, &MapSet.member?(stems, String.slice(found, 0, &1)))
  end

  # Earlier spans win.
  defp non_overlapping(spans) do
    spans
    |> Enum.reduce([], fn {start, len, _} = span, kept ->
      if Enum.any?(kept, fn {s, l, _} -> start < s + l and s < start + len end),
        do: kept,
        else: [span | kept]
    end)
    |> Enum.sort()
  end
end
