defmodule AnonimizedMcp.Masking.Patterns do
  @moduledoc """
  Finds personal data and credentials that have a fixed shape: e-mails,
  profile links, phone numbers, IBAN/NRB, payment cards, NIP and EU VAT
  numbers, PESEL, REGON, ID card and passport numbers, Polish vehicle
  plates and VINs, IP addresses,
  password hashes, JWTs and long random tokens; also street lines with a
  `ul.`/`al.` prefix and lines naming health care. Digit-based identifiers only
  count when their checksum holds, so amounts, dates and record numbers stay
  readable.
  """

  alias AnonimizedMcp.Masking.Identifiers

  @uuid ~r/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

  # Earlier patterns win when matches overlap.
  @patterns [
    # Health data is a special category: a line naming a clinic, a doctor or
    # a therapy is masked whole, so payments and invoices do not reveal who
    # was treated for what.
    {"SENSITIVE",
     ~r/[^\n]*\b(?:psychiatr|psycholog|psychoterap|terapi|terapeut|zdrowi[ae] psych|mental health|lekar|przychodni|szpital|klinik|clinic|hospital|poradni[aąeęiy]?\b|stomatolog|dentyst|dentist|ortodon|ginekolog|urolog|onkolog|kardiolog|dermatolog|neurolog|okulist|laryngolog|pediatr|fizjoterap|rehabilit|medycyn|medical|centrum medyczn|pharmac|aptek|medicover|lux ?med|enel-?med|nzoz|spzoz)[^\n]*/iu,
     nil},
    # Street lines named as such: ul. Długa 12/3, al. Jana Pawła II 5.
    {"ADDRESS",
     ~r/(?<!\p{L})(?:(?i:ul|al|os|pl)\.|(?i:ulica|aleja|osiedle|plac)\s)\s*\p{Lu}[\p{L}\-.' ]{1,40}?\s\d{1,4}[a-zA-Z]?(?:\s?\/\s?\d{1,4}[a-zA-Z]?)?(?![\p{N}-])/u,
     nil},
    {"EMAIL", ~r/(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}(?![\w-])/u, nil},
    # Profile links name a person; other URLs stay readable.
    {"PROFILE",
     ~r/(?:https?:\/\/)?(?:www\.)?(?:github\.com|gitlab\.com|linkedin\.com\/in|x\.com|twitter\.com|facebook\.com|instagram\.com|[\w-]+\.slack\.com\/team)\/[^\s\/?#"'<>]+\/?/i,
     nil},
    {:secret, ~r/\beyJ[\w-]+\.[\w-]+\.[\w-]+/, nil},
    {:secret, ~r/\$(?:argon2(?:id|i|d)|2[aby])\$[^\s"'}]+/, nil},
    {"IBAN",
     ~r/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b|\b\d{2}(?: ?\d{4}){6}\b/i,
     :iban},
    # Digit identifiers are bounded by letters and digits only, so the ones in
    # file names and keys (skan_44051401359.pdf, 44051401359-1) count too;
    # checksums keep other digit runs readable.
    {"CARD",
     ~r/(?<![\p{L}0-9])(?:\d{14,19}|\d{4}(?:[ -]\d{4}){3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{4,5})(?![\p{L}0-9])/u,
     :card},
    {"PESEL", ~r/(?<![\p{L}0-9])\d{11}(?![\p{L}0-9])/u, :pesel},
    # International numbers without '+', after PESEL: 48601234567, 0048601234567.
    {"PHONE", ~r/(?<![\p{L}0-9+])(?:00)?48\d{9}(?![\p{L}0-9])/u, nil},
    {"TAX_ID",
     ~r/(?<![\p{L}0-9])(?:PL)?(?:\d{10}|\d{3}-\d{3}-\d{2}-\d{2}|\d{3}-\d{2}-\d{2}-\d{3})(?![\p{L}0-9])/u,
     :nip},
    {"REGON", ~r/(?<![\p{L}0-9])(?:\d{14}|\d{9})(?![\p{L}0-9])/u, :regon},
    # Polish ID cards (ABA300000) and passports (CC7999486).
    {"ID", ~r/(?<![\p{L}0-9])[A-Z]{3} ?\d{6}(?![\p{L}0-9])/u, :id_card},
    {"ID", ~r/(?<![\p{L}0-9])[A-Z]{2} ?\d{7}(?![\p{L}0-9])/u, :passport},
    # EU VAT numbers outside Poland: country prefix and that country's length.
    # A sole trader's number can be their personal number.
    {"TAX_ID",
     ~r/(?<![\w-])(?:AT ?U\d{8}|BE ?[01]\d{9}|BG ?\d{9,10}|CY ?\d{8}[A-Z]|CZ ?\d{8,10}|DE ?\d{9}|DK ?\d{8}|EE ?\d{9}|EL ?\d{9}|ES ?[A-Z0-9]\d{7}[A-Z0-9]|FI ?\d{8}|FR ?[A-Z0-9]{2}\d{9}|HR ?\d{11}|HU ?\d{8}|IE ?\d[A-Z0-9+*]\d{5}[A-Z]{1,2}|IT ?\d{11}|LT ?(?:\d{9}|\d{12})|LU ?\d{8}|LV ?\d{11}|MT ?\d{8}|NL ?\d{9}B\d{2}|PT ?\d{9}|RO ?\d{2,10}|SE ?\d{12}|SI ?\d{8}|SK ?\d{10}|XI ?\d{9}(?:\d{3})?|GB ?\d{9}(?:\d{3})?|CHE[ -]?\d{3}\.?\d{3}\.?\d{3})(?![\w-])/,
     nil},
    # Polish vehicle plates (WA 12345, KR7XY12, WPI A123, WPI 12345,
    # W0 AUTO1): the model often labels only part of a plate or misses it
    # whole in a short cell, so the fixed shape is masked here, with the
    # distinguishing mark checked against the official table
    # (Identifiers.plate?/1): FV, ORD and PLN prefixes and short codes
    # (SE1234) stay readable, while real codes that also read as accounting
    # prefixes (PO, WZ) are masked. Boundaries also exclude `-` and `_`, so
    # a UUID segment or a random token containing a plate shape keeps its
    # whole-token detection. After the VAT pattern above, so a number both
    # shapes fit (RO12345) keeps its TAX_ID type.
    {"ID",
     ~r/(?<![\p{L}0-9_-])(?:[A-Z]{3}(?:[- \x{00A0}\x{202F}]{1,2})?[A-Z0-9]{4,5}|[A-Z]{2}(?:[- \x{00A0}\x{202F}]{1,2})?\d[A-Z0-9]{4}|[A-Z]\d(?:[- \x{00A0}\x{202F}]{1,2})?[A-Z][A-Z0-9]{2,4})(?![\p{L}0-9_-])/u,
     :plate},
    # VINs (1HGCM82633A004352): 17 characters, no I, O or Q (ISO 3779), the
    # last four numeric, with at least one letter so plain numbers stay.
    {"ID",
     ~r/(?<![\p{L}0-9_-])(?=[A-HJ-NPR-Z0-9]*[A-Z])[A-HJ-NPR-Z0-9]{13}\d{4}(?![\p{L}0-9_-])/u,
     nil},
    {"IP", ~r/\b(?:\d{1,3}\.){3}\d{1,3}\b/, :ipv4},
    # IPv6, also compressed (2a02:a311:4c3::1). At least three groups, so
    # loopback (::1), times (10:30:45) and Foo::Bar stay readable.
    {"IP", ~r/(?<![\w:])[0-9a-fA-F]{1,4}(?::{1,2}[0-9a-fA-F]{1,4}){2,7}(?:::)?(?![\w:])/, :ipv6},
    # International numbers in any grouping: +48 600 12 34 56, +1 (555) 123-4567.
    {"PHONE", ~r/(?<![\w+])\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,6}(?!\w)/, :phone_digits},
    {"PHONE", ~r/(?<!\w)(?:\+\d{2} ?)?(?:\(?\d{3}\)?[ -]?\d{3}[ -]?\d{3,4})(?:x\d+)?(?!\w)/, nil},
    {"PHONE", ~r/(?<![\p{L}0-9-])\d{2,3}[ -]\d{2,3}[ -]\d{2}[ -]\d{2}(?![\p{L}0-9-])/u, nil},
    # Polish landlines with the area code in brackets: (22) 123 45 67.
    {"PHONE", ~r/\(\d{2}\) ?\d{3}[ -]?\d{2}[ -]?\d{2}(?![\w-])/, nil},
    # Random tokens mix cases and digits; single-case runs are mostly hashes,
    # module names and ids that debugging needs. UUIDs are record ids too.
    {:secret,
     ~r/(?<![\w$\/.+=-])(?=[\w+=-]*\d)(?=[\w+=-]*[a-z])(?=[\w+=-]*[A-Z])[\w+=-]{24,}(?![\w$\/.+=-])/,
     :not_uuid}
  ]

  @type span :: {start :: non_neg_integer(), length :: pos_integer(), String.t() | :secret}

  @doc "Returns non-overlapping spans in `text`, as byte offsets, ordered by position."
  @spec spans(String.t()) :: [span()]
  def spans(text) do
    ((@patterns
      |> Enum.flat_map(fn {type, regex, check} ->
        if check == :plate do
          candidate_spans(
            text,
            regex,
            fn value, _, _ -> valid?(check, value) end,
            &retry_inside?/1
          )
          |> Enum.map(fn {start, len} -> {start, len, type} end)
        else
          for [{start, len}] <- Regex.scan(regex, text, return: :index),
              valid?(check, binary_part(text, start, len)),
              do: {start, len, type}
        end
      end)) ++ context_spans(text))
    # A whole secret wins over an identifier shape inside it, but not over
    # the patterns that name the whole line or address (SENSITIVE, EMAIL),
    # which keep their earlier place.
    |> remove_overlaps()
  end

  @doc false
  @spec priority(String.t() | :secret) :: 0 | 1 | 2
  def priority(:secret), do: 1
  def priority("ID"), do: 2
  def priority(_type), do: 0

  # Highest priority wins, ties by original order; overlapping spans are
  # dropped. Processing in priority order and keeping the kept spans in a
  # gb_tree keyed by start costs n log n: a span can only overlap the
  # kept neighbours around its own start.
  @spec remove_overlaps([span()]) :: [span()]
  def remove_overlaps(spans) do
    spans
    |> Enum.with_index()
    |> Enum.sort_by(fn {{_s, _l, type}, seq} -> {priority(type), seq} end)
    |> Enum.reduce({:gb_trees.empty(), :gb_trees.empty()}, fn {{start, len, type}, _seq},
                                                              {tree, by_end} ->
      if overlaps?(tree, by_end, start, start + len) do
        {tree, by_end}
      else
        {:gb_trees.insert(start, {len, type}, tree),
         :gb_trees.insert(-start, {len, type}, by_end)}
      end
    end)
    |> elem(0)
    |> :gb_trees.to_list()
    |> Enum.map(fn {start, {len, type}} -> {start, len, type} end)
  end

  # `by_end` is the same kept set keyed by negated start, so the kept span
  # with the largest start below `start` is its first entry at `-start + 1`.
  defp overlaps?(tree, by_neg_start, start, finish) do
    successor? =
      case :gb_trees.next(:gb_trees.iterator_from(start, tree)) do
        {key, _value, _iter} when key < finish -> true
        _other -> false
      end

    predecessor? =
      case :gb_trees.next(:gb_trees.iterator_from(-start + 1, by_neg_start)) do
        {neg_key, {len, _type}, _iter} when -neg_key + len > start -> true
        _other -> false
      end

    successor? or predecessor?
  end

  # Regex.scan/3 skips past a candidate that validation rejects, so a real
  # plate right behind a look-alike ("KOD W0KOT") is never tried. One scan
  # over the whole text keeps this linear; a rejected candidate is retried
  # only in the small slice after its separator, and only when its first
  # token is not a real distinguishing prefix (otherwise the whole
  # candidate is one attempted plate, "W0 A1BCD").
  defp candidate_spans(text, regex, valid?, retry?) do
    Enum.flat_map(Regex.scan(regex, text, return: :index), fn [{start, len}] ->
      value = binary_part(text, start, len)

      cond do
        valid?.(value, start, len) ->
          [{start, len}]

        retry?.(value) ->
          retry_after_separator(text, regex, valid?, value, start)

        true ->
          []
      end
    end)
  end

  @separators [" ", "\u00A0", "\u202F"]

  defp retry_after_separator(text, regex, valid?, value, start) do
    with {index, sep_len} <- :binary.match(value, @separators ++ ["-"]),
         separator when separator in @separators <- binary_part(value, index, sep_len) do
      from = start + index + sep_len

      # Align the slice end to a character boundary (a cut through a
      # multi-byte character is invalid UTF-8 for the /u regex), and do
      # not let a match ending exactly at the slice end pass when more
      # text follows: the number may continue past the slice, and the
      # slice end is not a word boundary.
      slice =
        binary_part(text, from, min(64, byte_size(text) - from))
        |> drop_trailing_partial_bytes()

      reaches_text_end = from + byte_size(slice) >= byte_size(text)

      case Regex.run(regex, slice, return: :index) do
        [{rel, len} | _] ->
          sub = binary_part(slice, rel, len)

          if String.trim(binary_part(slice, 0, rel)) == "" and
               (reaches_text_end or rel + len < byte_size(slice)) and
               valid?.(sub, from + rel, len),
             do: [{from + rel, len}],
             else: []

        _ ->
          []
      end
    else
      _ -> []
    end
  end

  defp retry_inside?(value) do
    value
    |> String.split(~r/[\s\-\x{00A0}\x{202F}]/u, parts: 2)
    |> hd()
    |> Identifiers.plate_prefix?()
    |> Kernel.!()
  end

  defp valid?(nil, _value), do: true
  defp valid?(:iban, value), do: Identifiers.iban?(value)
  defp valid?(:pesel, value), do: Identifiers.pesel?(value)
  defp valid?(:nip, value), do: Identifiers.nip?(String.replace(value, "-", ""))
  defp valid?(:regon, value), do: Identifiers.regon?(value) and not version?(value)
  defp valid?(:card, value), do: Identifiers.card?(value)
  defp valid?(:id_card, value), do: Identifiers.id_card?(value)
  defp valid?(:passport, value), do: Identifiers.passport?(value)

  defp valid?(:ipv6, value),
    do: match?({:ok, _}, :inet.parse_ipv6strict_address(String.to_charlist(value)))

  defp valid?(:not_uuid, value), do: not Regex.match?(@uuid, value)
  defp valid?(:plate, value), do: Identifiers.plate?(value)

  defp valid?(:phone_digits, value),
    do: (value |> String.replace(~r/\D/, "") |> byte_size()) in 8..15

  defp valid?(:ipv4, value),
    do: value |> String.split(".") |> Enum.all?(&(String.to_integer(&1) < 256))

  # Lower-case plates and VINs without a numeric tail are only masked next
  # to words that name them, so ordinary lower-case tokens stay readable.
  @plate_context ~r/(?<![\p{L}0-9])(?:rej(?![\p{L}0-9])|rejestr|tablic|pojazd)/iu
  @vin_context ~r/(?<![\p{L}0-9])(?:vin(?![\p{L}0-9])|nadwozi)/iu

  @candidate ~r/(?<![\p{L}0-9_-])(?:[A-Za-z]{3}(?:[- \x{00A0}\x{202F}]{1,2})?[A-Za-z0-9]{4,5}|[A-Za-z]{2}(?:[- \x{00A0}\x{202F}]{1,2})?\d[A-Za-z0-9]{4}|[A-Za-z]\d(?:[- \x{00A0}\x{202F}]{1,2})?[A-Za-z][A-Za-z0-9]{2,4}|[A-Za-z0-9]{17})(?![\p{L}0-9_-])/u

  defp context_spans(text) do
    plates =
      candidate_spans(
        text,
        ~r/(?<![\p{L}0-9_-])(?:[A-Za-z]{3}(?:[- \x{00A0}\x{202F}]{1,2})?[A-Za-z0-9]{4,5}|[A-Za-z]{2}(?:[- \x{00A0}\x{202F}]{1,2})?\d[A-Za-z0-9]{4}|[A-Za-z]\d(?:[- \x{00A0}\x{202F}]{1,2})?[A-Za-z][A-Za-z0-9]{2,4})(?![\p{L}0-9_-])/u,
        fn value, start, len ->
          Identifiers.plate?(value) and near?(text, start, len, @plate_context)
        end,
        &retry_inside?/1
      )
      |> Enum.map(fn {start, len} -> {start, len, "ID"} end)

    vins =
      candidate_spans(
        text,
        ~r/(?<![\p{L}0-9_-])[A-Za-z0-9]{17}(?![\p{L}0-9_-])/u,
        fn value, start, len ->
          vin_shaped?(value) and
            ((value == String.upcase(value) and Identifiers.vin?(value)) or
               near?(text, start, len, @vin_context))
        end,
        fn _value -> false end
      )
      |> Enum.map(fn {start, len} -> {start, len, "ID"} end)

    plates ++ vins
  end

  defp vin_shaped?(value) do
    upcased = String.upcase(value)

    String.match?(upcased, ~r/^[A-HJ-NPR-Z0-9]{17}$/) and
      Regex.match?(~r/[A-Z]/, upcased) and Regex.match?(~r/\d/, upcased)
  end

  # The label may sit before the identifier or right after it, but a label
  # that belongs to a neighbouring identifier does not count, and a match
  # cut by the edge of the context window is not a word boundary. Only a
  # bounded window (128 bytes, aligned to a character boundary) is looked
  # at, so the cost stays constant whatever the text length.
  @context_window 128

  @spec near?(String.t(), non_neg_integer(), non_neg_integer(), Regex.t()) :: boolean()
  defp near?(text, start, len, trigger) do
    {before, before_truncated} = window_before(text, start)
    {after_text, after_extended, after_truncated, next_char} = window_after(text, start + len)

    before_label?(before, trigger, before_truncated) or
      after_label?(after_text, after_extended, trigger, after_truncated, next_char)
  end

  defp window_before(text, start) do
    size = min(@context_window, start)
    from = start - size
    slice = binary_part(text, from, size)
    aligned = drop_leading_continuation_bytes(slice)
    {aligned, from + (size - byte_size(aligned)) > 0}
  end

  defp window_after(text, from) do
    remaining = byte_size(text) - from
    size = min(@context_window, remaining)
    slice = binary_part(text, from, size) |> drop_trailing_partial_bytes()
    # The neighbour check looks a little past the window, so a candidate
    # cut by the window edge still counts as a candidate.
    extended_size = min(@context_window + 32, remaining)
    extended = binary_part(text, from, extended_size) |> drop_trailing_partial_bytes()

    next_char =
      if from + byte_size(slice) < byte_size(text) do
        {grapheme, _} =
          String.next_grapheme(
            binary_part(text, from + byte_size(slice), byte_size(text) - from - byte_size(slice))
          )

        grapheme
      end

    {slice, extended, byte_size(slice) < remaining, next_char}
  end

  defp drop_leading_continuation_bytes(<<b, rest::binary>>) when b in 128..191,
    do: drop_leading_continuation_bytes(rest)

  defp drop_leading_continuation_bytes(binary), do: binary

  defp drop_trailing_partial_bytes(binary) do
    if String.valid?(binary),
      do: binary,
      else: drop_trailing_partial_bytes(binary_part(binary, 0, byte_size(binary) - 1))
  end

  defp before_label?(slice, trigger, truncated) do
    Enum.any?(Regex.scan(trigger, slice, return: :index), fn [{s, l}] ->
      between = binary_part(slice, s + l, byte_size(slice) - s - l)

      not (truncated and s == 0) and not candidate_immediately_after?(between)
    end)
  end

  defp after_label?(slice, extended, trigger, truncated, next_char) do
    Enum.any?(Regex.scan(trigger, slice, return: :index), fn [{s, l}] ->
      remainder = binary_part(extended, s + l, byte_size(extended) - s - l)

      # A label ending exactly at the window edge is complete when the
      # next character past the window is not a letter or digit.
      complete_at_edge? =
        not (truncated and s + l == byte_size(slice)) or
          (next_char != nil and not Regex.match?(~r/[\p{L}0-9]/u, next_char))

      complete_at_edge? and not candidate_immediately_after?(remainder)
    end)
  end

  # The trigger names the candidate only when that candidate is the first
  # token after it (separated by punctuation or spaces alone). A candidate
  # further away has its own label standing between it and this trigger,
  # so it must not steal this one.
  defp candidate_immediately_after?(remainder) do
    case Regex.run(~r/[\p{L}0-9]/u, remainder, return: :index) do
      [{pos, _len} | _] ->
        match?(
          [{0, _} | _],
          Regex.run(@candidate, binary_part(remainder, pos, byte_size(remainder) - pos),
            return: :index
          )
        )

      nil ->
        false
    end
  end

  # Migration versions and other timestamps (20241018120000) are 14 digits
  # too; a REGON that also reads as a date and time is rare.
  defp version?(
         <<y::binary-4, mo::binary-2, d::binary-2, h::binary-2, mi::binary-2, s::binary-2>>
       ),
       do: match?({:ok, _}, NaiveDateTime.from_iso8601("#{y}-#{mo}-#{d}T#{h}:#{mi}:#{s}"))

  defp version?(_value), do: false
end
