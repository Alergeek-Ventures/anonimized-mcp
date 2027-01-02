defmodule AnonimizedMcp.Masking.Patterns do
  @moduledoc """
  Finds personal data and credentials that have a fixed shape: e-mails,
  profile links, phone numbers, IBAN/NRB, payment cards, NIP and EU VAT
  numbers, PESEL, REGON, ID card and passport numbers, Polish vehicle
  plates and VINs, KSeF invoice numbers and collective identifiers, IP
  addresses, password hashes, JWTs and long random tokens; also street lines with a
  `ul.`/`al.` prefix and lines naming health care. Most digit-based
  identifiers only count when their checksum holds, so amounts, dates and
  record numbers stay readable; KSeF numbers deliberately do not check one.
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
    # KSeF numbers (35 characters; the 36-character form with a dash in the
    # middle of the hex part is the KSeF 1.0 compatibility variant) and
    # collective identifiers (IZ + YYYYMM instead of a date), per the
    # Ministry of Finance API documentation: a taxpayer prefix (a NIP, or
    # the non-NIP prefixes the 1.0 pattern allows), a date, 12 hex
    # characters and a 2-character CRC-8 tail. No checksum is validated:
    # the shape alone is specific enough, and a mistyped copy must not
    # slip through. Before TAX_ID, so the whole number wins over its NIP
    # prefix. Boundaries are letters and digits only, as for the digit
    # identifiers below, so the number counts in file names and URLs.
    {"KSEF",
     ~r/(?<![\p{L}0-9])(?:(?:\d{10}|M\d{9}|[A-Z]{3}\d{7})-\d{8}|\d{10}-IZ\d{6})-[0-9A-F]{6}-?[0-9A-F]{6}-[0-9A-F]{2}(?![\p{L}0-9])/iu,
     nil},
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
    all_spans(text)
    |> drop_labelled_secret(text)
    |> remove_overlaps()
  end

  defp all_spans(text) do
    (@patterns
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
     end)) ++ context_spans(text)
  end

  # A secret span that only glues a plain label to a KSeF number
  # (`?ksef=...`, `faktura_...` at the end of a string) is not credential
  # material: the label alone is no secret, only the number's own
  # capitals and digits complete the random-token shape. Drop such a
  # secret so the number keeps its KSEF alias, unless the part outside
  # the numbers is itself credential-shaped -- 24 or more characters
  # with letters and digits, like the random prefix of a token, a long
  # hex run or a password hash -- in which case the whole token stays a
  # secret (see the priority tiers below). A short label fails that
  # length on its own. gb_trees keep this at n log n.
  defp drop_labelled_secret(spans, text) do
    secrets = for {s, l, :secret} <- spans, do: {s, l}
    ksefs = for {s, l, "KSEF"} <- spans, do: {s, l}

    if secrets == [] or ksefs == [] do
      spans
    else
      by_start = :gb_trees.from_list(ksefs)

      labelled =
        for {ss, sl} <- secrets,
            labelled_secret?(by_start, text, ss, sl),
            into: MapSet.new(),
            do: {ss, sl}

      Enum.reject(spans, fn {s, l, type} ->
        type == :secret and MapSet.member?(labelled, {s, l})
      end)
    end
  end

  defp labelled_secret?(by_start, text, ss, sl) do
    case contained_ksefs(:gb_trees.iterator_from(ss, by_start), ss + sl, []) do
      [] ->
        false

      ksefs ->
        outside =
          ksefs
          |> Enum.reduce({ss, []}, fn {ks, kl}, {cursor, parts} ->
            {ks + kl, [binary_part(text, cursor, ks - cursor) | parts]}
          end)
          |> then(fn {cursor, parts} ->
            [binary_part(text, cursor, ss + sl - cursor) | parts]
          end)
          |> Enum.reverse()
          |> IO.iodata_to_binary()

        not credential_material?(outside)
    end
  end

  defp contained_ksefs(iter, finish, acc) do
    case :gb_trees.next(iter) do
      {ks, kl, next} when ks + kl <= finish ->
        contained_ksefs(next, finish, [{ks, kl} | acc])

      _other ->
        Enum.reverse(acc)
    end
  end

  # The part of a secret span outside its KSeF numbers is credential
  # material when it could stand as secret matter on its own: at least
  # the random-token minimum length, with letters and digits. Shorter
  # parts are labels (`?ksefNumber1=`, `faktura_`), whatever their case
  # mix; a long lowercase hex run or hash body counts here too.
  defp credential_material?(outside) do
    byte_size(outside) >= 24 and
      String.match?(outside, ~r/\d/) and
      String.match?(outside, ~r/\p{L}/u)
  end

  # Priority tiers, lowest wins: patterns that name the whole line or
  # address (0) beat a whole secret (1), which beats a KSeF number (2),
  # which beats the other identifier shapes (3, including the TAX_ID and
  # PHONE spans inside a number), which beat ID shapes (4). A secret
  # therefore masks a token whole instead of leaving its random prefix
  # readable next to an identifier alias, and a KSeF number masks whole
  # instead of leaving its tail readable next to a TAX_ID alias.
  @doc false
  @spec priority(String.t() | :secret) :: 0 | 1 | 2 | 3 | 4
  def priority(:secret), do: 1
  def priority("KSEF"), do: 2
  def priority("ID"), do: 4
  def priority(type) when type in ["SENSITIVE", "EMAIL", "ADDRESS", "PROFILE"], do: 0
  def priority(_type), do: 3
  # Overlapping spans are resolved in one sweep sorted by start:
  # spans chained by overlaps form a group, each group is settled on
  # its own, and the groups are already in start order. Priority
  # selection (below) runs per group first: highest priority wins,
  # ties by original order. A span dropped there may stick out past
  # the kept ones (a card number glued to a random token, an IBAN
  # borrowing a KSeF number's NIP digits); when the sticking-out span
  # is a secret or a KSeF number, or overlaps a kept secret or KSeF
  # number, neither side may stay readable, so the whole group
  # merges into the union of its ranges, typed by the
  # highest-priority participant. Groups whose dropped spans are all
  # covered by the kept ones, or stick out without a secret or KSeF
  # number taking part, keep the priority result unchanged.
  @spec remove_overlaps([span()]) :: [span()]
  def remove_overlaps(spans) do
    spans
    |> Enum.with_index()
    |> Enum.sort_by(fn {{start, _len, _type}, seq} -> {start, seq} end)
    |> overlap_groups()
    |> Enum.flat_map(&resolve_group/1)
    |> Enum.map(fn {{start, len, type}, _seq} -> {start, len, type} end)
  end

  # Groups of spans chained by overlaps, in start order: a span joins
  # the open group while it starts before the group's furthest end.
  defp overlap_groups(indexed) do
    indexed
    |> Enum.reduce({[], [], 0}, fn {{start, len, _type}, _seq} = span, {done, group, finish} ->
      if group != [] and start < finish do
        {done, [span | group], max(finish, start + len)}
      else
        done = if group == [], do: done, else: [Enum.reverse(group) | done]
        {done, [span], start + len}
      end
    end)
    |> then(fn {done, group, _finish} ->
      done = if group == [], do: done, else: [Enum.reverse(group) | done]
      Enum.reverse(done)
    end)
  end

  defp resolve_group(group) do
    {kept, _tree, _by_neg_start} = select_indexed(group)

    if merge_needed?(group, kept) do
      [union_span(group)]
    else
      kept
    end
  end

  # True when some dropped span sticks out past the kept ranges and a
  # secret or a KSeF number takes part in that overlap. Kept ranges
  # are merged into gap-free runs; a dropped span is covered when one
  # run holds it whole. Both dropped spans and runs are in start
  # order, so one pass with two advancing pointers decides it.
  defp merge_needed?(group, kept) do
    kept_seqs = MapSet.new(kept, fn {_span, seq} -> seq end)

    dropped =
      Enum.reject(group, fn {_span, seq} -> MapSet.member?(kept_seqs, seq) end)

    secret_kept =
      Enum.filter(kept, fn {{_s, _l, type}, _seq} -> type in [:secret, "KSEF"] end)

    merge_needed?(dropped, kept_runs(kept), kept_runs(secret_kept))
  end

  defp merge_needed?([], _runs, _secret_runs), do: false

  defp merge_needed?([{{start, len, type}, _seq} | rest], runs, secret_runs) do
    finish = start + len
    runs = Enum.drop_while(runs, fn {_run_start, run_finish} -> run_finish <= start end)

    secret_runs =
      Enum.drop_while(secret_runs, fn {_run_start, run_finish} -> run_finish <= start end)

    covered =
      case runs do
        [{run_start, run_finish} | _] -> run_start <= start and finish <= run_finish
        [] -> false
      end

    cond do
      covered ->
        merge_needed?(rest, runs, secret_runs)

      type in [:secret, "KSEF"] ->
        true

      match?([{run_start, _run_finish} | _] when run_start < finish, secret_runs) ->
        true

      true ->
        merge_needed?(rest, runs, secret_runs)
    end
  end

  # Kept spans (pairwise disjoint, in start order) as maximal ranges
  # without gaps between them.
  defp kept_runs(kept) do
    kept
    |> Enum.map(fn {{start, len, _type}, _seq} -> {start, start + len} end)
    |> Enum.reduce([], fn
      {start, finish}, [{run_start, run_finish} | rest] when start <= run_finish ->
        [{run_start, max(run_finish, finish)} | rest]

      {start, finish}, runs ->
        [{start, finish} | runs]
    end)
    |> Enum.reverse()
  end

  # Highest priority wins, ties by original order; overlapping spans are
  # dropped. Processing in priority order and keeping the kept spans in a
  # gb_tree keyed by start costs n log n: a span can only overlap the
  # kept neighbours around its own start.
  defp select_indexed(indexed) do
    {tree, by_neg_start} =
      indexed
      |> Enum.sort_by(fn {{_s, _l, type}, seq} -> {priority(type), seq} end)
      |> Enum.reduce({:gb_trees.empty(), :gb_trees.empty()}, fn {{start, len, type}, seq},
                                                                {tree, by_neg_start} ->
        if overlaps?(tree, by_neg_start, start, start + len) do
          {tree, by_neg_start}
        else
          {:gb_trees.insert(start, {len, type, seq}, tree),
           :gb_trees.insert(-start, {len, type, seq}, by_neg_start)}
        end
      end)

    kept =
      tree
      |> :gb_trees.to_list()
      |> Enum.map(fn {start, {len, type, seq}} -> {{start, len, type}, seq} end)

    {kept, tree, by_neg_start}
  end

  defp union_span(participants) do
    start = participants |> Enum.map(fn {{s, _l, _t}, _seq} -> s end) |> Enum.min()

    finish =
      participants
      |> Enum.map(fn {{s, l, _t}, _seq} -> s + l end)
      |> Enum.max()

    {{_s, _l, type}, _seq} =
      Enum.min_by(participants, fn {{_s, _l, t}, seq} -> {priority(t), seq} end)

    seq = participants |> Enum.map(fn {_span, seq} -> seq end) |> Enum.min()
    {{start, finish - start, type}, seq}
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
        {neg_key, {len, _type, _seq}, _iter} when -neg_key + len > start -> true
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

  # A rejected candidate hides the tail after its first separator when
  # the scan matched across it ("KOD W0KOT", "LUB W0KOT"), so the tail is
  # retried as a candidate of its own. A letter-and-digit head is an
  # individualized plate instead: the tail is its serial ("W0 A1BCD").
  defp retry_inside?(value) do
    head =
      value
      |> String.split(~r/[\s\-\x{00A0}\x{202F}]/u, parts: 2)
      |> hd()

    not (Regex.match?(~r/^[A-Za-z]\d$/, head) and Identifiers.plate_prefix?(head))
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

  # Lower-case plates and VINs without a valid numeric tail are only masked
  # when a word names them. One label covers its whole segment: every
  # candidate of the matching kind after it, up to the next newline,
  # semicolon or label; once the list has started, a token that is
  # neither a candidate nor a list conjunction ends it. A label after a
  # candidate covers only that
  # candidate, and only when no segment boundary and no other candidate
  # stands between them. Label words match whole ("rejestracyjny",
  # "nadwozia"), so the label of the next segment cannot reach back.
  @plate_label ~r/(?<![\p{L}0-9])(?:rej\.?(?![\p{L}0-9])|rejestr\p{L}*(?![\p{L}0-9])|tablic\p{L}*(?![\p{L}0-9])|pojazd\p{L}*(?![\p{L}0-9]))/iu
  @vin_label ~r/(?<![\p{L}0-9])(?:vin(?![\p{L}0-9])|nadwozi\p{L}*(?![\p{L}0-9]))/iu

  defp context_spans(text) do
    plate_labels = label_spans(text, @plate_label)
    vin_labels = label_spans(text, @vin_label)
    boundaries = boundary_tree(text, plate_labels ++ vin_labels)

    plate_candidates =
      candidate_spans(
        text,
        ~r/(?<![\p{L}0-9_-])(?:[A-Za-z]{3}(?:[- \x{00A0}\x{202F}]{1,2})?[A-Za-z0-9]{4,5}|[A-Za-z]{2}(?:[- \x{00A0}\x{202F}]{1,2})?\d[A-Za-z0-9]{4}|[A-Za-z]\d(?:[- \x{00A0}\x{202F}]{1,2})?[A-Za-z][A-Za-z0-9]{2,4})(?![\p{L}0-9_-])/u,
        fn value, _, _ -> Identifiers.plate?(value) end,
        &retry_inside?/1
      )

    vin_candidates =
      candidate_spans(
        text,
        ~r/(?<![\p{L}0-9_-])[A-Za-z0-9]{17}(?![\p{L}0-9_-])/u,
        fn value, _, _ -> vin_shaped?(value) end,
        fn _value -> false end
      )

    all_candidates = Enum.sort_by(plate_candidates ++ vin_candidates, &elem(&1, 0))

    plates =
      labelled(plate_candidates, text, boundaries, plate_labels, all_candidates)
      |> Enum.map(fn {start, len} -> {start, len, "ID"} end)

    labelled_vins =
      labelled(vin_candidates, text, boundaries, vin_labels, all_candidates) |> MapSet.new()

    filtered_vins =
      Enum.filter(vin_candidates, fn {start, len} = candidate ->
        value = binary_part(text, start, len)

        (value == String.upcase(value) and Identifiers.vin?(value)) or
          MapSet.member?(labelled_vins, candidate)
      end)
      |> Enum.map(fn {start, len} -> {start, len, "ID"} end)

    plates ++ filtered_vins
  end

  defp vin_shaped?(value) do
    upcased = String.upcase(value)

    String.match?(upcased, ~r/^[A-HJ-NPR-Z0-9]{17}$/) and
      Regex.match?(~r/[A-Z]/, upcased) and Regex.match?(~r/\d/, upcased)
  end

  defp label_spans(text, regex),
    do: for([{start, len}] <- Regex.scan(regex, text, return: :index), do: {start, len})

  # Segment boundaries are newlines, semicolons and label starts.
  defp boundary_tree(text, labels) do
    positions =
      for [{start, _len}] <- Regex.scan(~r/[\n;\r]/, text, return: :index), do: start

    (positions ++ Enum.map(labels, &elem(&1, 0)))
    |> Enum.uniq()
    |> Enum.map(&{&1, true})
    |> :gb_trees.from_list()
  end

  defp labelled(candidates, text, boundaries, labels, all_candidates) do
    by_start = :gb_trees.from_list(labels)

    by_neg_start =
      :gb_trees.from_list(Enum.map(labels, fn {start, len} -> {-start, len} end))

    by_candidate =
      :gb_trees.from_list(Enum.map(all_candidates, fn {start, len} -> {start, len} end))

    forward = forward_labelled(text, by_neg_start, boundaries, all_candidates)

    Enum.filter(candidates, fn {start, len} ->
      MapSet.member?(forward, {start, len}) or
        backward_labelled?(start, start + len, by_start, boundaries, by_candidate)
    end)
  end

  # A candidate is in the list a label opened when no boundary stands
  # between the label and it and every candidate since the label is
  # chained by list gaps; a broken chain stays broken until the next label.
  defp forward_labelled(text, by_neg_start, boundaries, all_candidates) do
    {forward, _prev} =
      Enum.reduce(all_candidates, {MapSet.new(), nil}, fn {start, len} = candidate,
                                                          {forward, prev} ->
        label_end = predecessor_label_end(by_neg_start, start)

        in_list =
          label_end != nil and label_end <= start and
            not between?(boundaries, label_end, start) and
            chain_gap?(text, prev, label_end, start)

        {if(in_list, do: MapSet.put(forward, candidate), else: forward),
         {start, start + len, in_list}}
      end)

    forward
  end

  defp predecessor_label_end(by_neg_start, start) do
    case :gb_trees.next(:gb_trees.iterator_from(-start, by_neg_start)) do
      {neg_start, label_len, _iter} -> -neg_start + label_len
      _none -> nil
    end
  end

  # The first candidate after a label may have prose before it; later
  # ones only list punctuation and conjunctions since the previous
  # candidate, which must itself be in the list.
  defp chain_gap?(_text, nil, _label_end, _start), do: true

  defp chain_gap?(text, {prev_start, prev_end, prev_in_list}, label_end, start) do
    prev_start < label_end or
      (prev_in_list and gap_clean?(text, prev_end, start))
  end

  defp gap_clean?(text, from, to) do
    cleaned =
      text
      |> binary_part(from, to - from)
      |> String.downcase()
      |> String.replace(~r/(?<![\p{L}0-9])(?:i|lub|oraz|a)(?![\p{L}0-9])/u, " ")

    not Regex.match?(~r/[\p{L}0-9]/u, cleaned)
  end

  defp backward_labelled?(start, finish, by_start, boundaries, by_candidate) do
    case :gb_trees.next(:gb_trees.iterator_from(finish, by_start)) do
      {label_start, _label_len, _iter} ->
        not between?(boundaries, finish, label_start) and
          not between?(by_candidate, start + 1, label_start)

      _none ->
        false
    end
  end

  defp drop_trailing_partial_bytes(binary) do
    if String.valid?(binary),
      do: binary,
      else: drop_trailing_partial_bytes(binary_part(binary, 0, byte_size(binary) - 1))
  end

  # Whether the tree holds a key in [from, to).
  defp between?(tree, from, to) do
    case :gb_trees.next(:gb_trees.iterator_from(from, tree)) do
      {key, _value, _iter} when key < to -> true
      _other -> false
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
