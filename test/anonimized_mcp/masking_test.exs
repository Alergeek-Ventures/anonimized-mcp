defmodule AnonimizedMcp.MaskingTest do
  use ExUnit.Case, async: true

  alias AnonimizedMcp.Masking
  alias AnonimizedMcp.Masking.{Aliases, Composites, Lineage, Patterns}

  @text {Postgrex.Extensions.Raw, nil}
  @json {Postgrex.Extensions.JSONB, nil}
  @alias ~r/^[A-Z_]+_[a-z2-7]{8}$/

  defp mask(names, rows, types \\ nil),
    do: Masking.mask("test", names, types || Enum.map(names, fn _ -> @text end), rows)

  # Masks `rows` as the result of `sql` in a source of its own.
  defp mask_query(sql, columns, rows) do
    {:ok, %{stmts: [%{stmt: statement}]}} = PgQuery.parse(sql)
    source = "lineage-#{System.unique_integer([:positive])}"
    types = Enum.map(columns, fn _ -> @text end)
    lineage = Lineage.columns(statement, columns)
    Masking.mask(source, columns, types, rows, lineage: lineage)
  end

  test "aliases identifiers with a valid checksum and keeps technical values" do
    [[note]] =
      mask(["note"], [
        [
          "Invoice FV/12/10/2026 for NIP 5260250274, IBAN PL61109010140000071219812874, " <>
            "jan@example.com, record 1b4e28ba-2fa1-11d2-883f-0016d3cca427 at 2026-10-18T09:12:44Z, 1230.00 PLN"
        ]
      ])

    assert note =~ ~r/NIP TAX_ID_[a-z2-7]{8}, IBAN IBAN_[a-z2-7]{8}, EMAIL_[a-z2-7]{8}/
    assert note =~ "FV/12/10/2026"

    assert note =~
             "record 1b4e28ba-2fa1-11d2-883f-0016d3cca427 at 2026-10-18T09:12:44Z, 1230.00 PLN"
  end

  test "masks profile links and phone numbers" do
    for text <- [
          "https://github.com/someone",
          "https://www.linkedin.com/in/some-one-123/",
          "linkedin.com/in/someone",
          "https://example.slack.com/team/U01ABCDEF",
          "+48 600 12 34 56",
          "+1 (555) 123-4567",
          "+420 12 345 67 89",
          "+48600123456",
          "60 123-45-67",
          "(22) 123 45 67",
          "(22) 123-45-67"
        ] do
      assert [{0, len, type}] = Patterns.spans(text), text
      assert len == byte_size(String.trim_trailing(text, "/")) or len == byte_size(text), text
      assert type in ["PROFILE", "PHONE"], text
    end

    assert [] = Patterns.spans("https://github.com")
    assert [] = Patterns.spans("version 1.2.3 released 2026-10-19, order +5 items")
  end

  test "masks EU VAT numbers by country prefix and length" do
    for text <-
          ~w(SE559460010701 DE123456789 FR12345678901 NL123456789B01 ATU12345678 CHE-123.456.789) do
      assert [{0, len, "TAX_ID"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end

    assert [] = Patterns.spans("DE12345 SE1234 version FR2")
  end

  test "digit patterns need a valid checksum" do
    assert [{0, 11, "PESEL"}] = Patterns.spans("44051401359")
    assert [] = Patterns.spans("44051401358")
  end

  test "finds names in free text and reuses their alias elsewhere" do
    [[name], [note]] =
      mask(["text"], [
        ["Jan Kowalski"],
        ["Kontakt: Jan Kowalski, tel. 600 123 456. Płaci po terminie."]
      ])

    assert name =~ ~r/^NAME_[a-z2-7]{8}$/
    assert note =~ ~r/^Kontakt: #{name}, tel\. PHONE_[a-z2-7]{8}\. Płaci po terminie\.$/
  end

  test "keeps currency and country codes readable, also as JSON keys" do
    codes = ~w(AED HUF RON MAD ZAR JOD XAU PL SA)

    assert [[^codes, rates]] =
             mask(["codes", "rates"], [[codes, Map.new(codes, &{&1, "1.5"})]], [@text, @json])

    assert Map.keys(rates) |> Enum.sort() == Enum.sort(codes)
  end

  test "finds names written in capitals only" do
    assert [[name]] = mask(["name"], [["JAN KOWALSKI"]])
    assert name =~ ~r/^NAME_[a-z2-7]{8}$/
  end

  test "keeps whitespace around a masked value visible" do
    assert [[masked]] = mask(["tax_id"], [["5260250274 "]])
    assert masked =~ ~r/^TAX_ID_[a-z2-7]{8} $/
  end

  test "masks KSeF numbers inside JSON job errors, with the plain-text alias" do
    # Invented number: sequential NIP, date, hex part and a wrong CRC-8 tail.
    ksef = "1234567802-20260115-A1B2C3D4E5F6-AB"
    ksef36_lower = "1234567802-20260115-a1b2c3-d4e5f6-ab"

    error =
      "** (RuntimeError) rejected invoice documents: #{ksef} " <>
        "for NIP 1234567802, jan@example.com"

    [[plain, errors, other]] =
      mask(
        ["note", "errors", "copy"],
        [
          [ksef, [%{"message" => error, "attempt" => 2}], ksef36_lower]
        ],
        [@text, @json, @text]
      )

    assert plain =~ ~r/^KSEF_[a-z2-7]{8}$/
    # The 36-character lower-case form is the same number.
    assert other == plain

    assert [%{"message" => masked, "attempt" => 2}] = errors
    assert masked =~ "rejected invoice documents: #{plain} for NIP "
    assert masked =~ ~r/TAX_ID_[a-z2-7]{8}, EMAIL_[a-z2-7]{8}/
    refute String.contains?(masked, ksef)
    refute String.contains?(masked, "1234567802-2026")
    refute String.contains?(masked, "A1B2C3D4E5F6")
  end

  test "masks KSeF numbers in account-named columns with the same alias" do
    ksef = "1234567802-20260115-A1B2C3D4E5F6-AB"

    [[plain, account]] =
      mask(["note", "rachunek"], [[ksef, "invoice #{ksef} copy"]])

    assert plain =~ ~r/^KSEF_[a-z2-7]{8}$/
    assert account == "invoice #{plain} copy"
  end

  test "keeps a KSeF alias in an account-column file name" do
    ksef = "1234567802-20260115-a1b2c3d4e5f6-ab"

    [[plain, account]] =
      mask(["note", "rachunek"], [[ksef, "faktura_2026_" <> ksef]])

    assert account == "faktura_2026_" <> plain
  end

  test "masks a bad-checksum account number next to a KSeF number in an account column" do
    ksef = "1234567802-20260115-A1B2C3D4E5F6-AB"

    [[plain, account]] =
      mask(["note", "rachunek"], [[ksef, "98765432101234567890123456 #{ksef}"]])

    assert account =~ ~r/^IBAN_[a-z2-7]{8} /
    assert String.ends_with?(account, " " <> plain)
  end

  test "withholds credentials by column name, JSON key and shape" do
    [[password, args, error]] =
      mask(
        ["hashed_password", "args", "error"],
        [
          [
            "$argon2id$v=19$m=65536,t=3,p=4$abc",
            %{"invoice_id" => 42, "encryption_key" => "abc", "nested" => %{"api_token" => "x"}},
            "auth failed for eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
          ]
        ],
        [@text, @json, @text]
      )

    assert password == "[secret]"

    assert args == %{
             "invoice_id" => 42,
             "encryption_key" => "[secret]",
             "nested" => %{"api_token" => "[secret]"}
           }

    assert error == "auth failed for [secret]"
  end

  test "returns composite values as lists" do
    assert [[["PLN", "123.45"]]] = mask(["amount"], [[{"PLN", Decimal.new("123.45")}]])
  end

  test "aliases dates in birth date columns" do
    assert [[birth, issued]] =
             mask(["birth_date", "issued_on"], [[~D[1980-05-17], ~D[2026-10-01]]])

    assert birth =~ ~r/^BIRTHDATE_[a-z2-7]{8}$/
    assert issued == ~D[2026-10-01]
  end

  test "masks arrays, JSON and composites in birth date columns without raising" do
    assert [[dates, info, record, text]] =
             mask(
               ["birth_dates", "birth_info", "birth_record", "birthday"],
               [
                 [
                   [~D[1987-03-14], nil, ~D[1990-01-02]],
                   %{"date" => "1980-05-17", "note" => nil},
                   {~D[1980-05-17], 3},
                   "17 maja 1980"
                 ]
               ]
             )

    assert [first, nil, second] = dates
    assert first =~ ~r/^BIRTHDATE_/ and second =~ ~r/^BIRTHDATE_/
    assert %{"date" => "BIRTHDATE_" <> _, "note" => nil} = info
    assert [<<"BIRTHDATE_", _::binary>>, <<"BIRTHDATE_", _::binary>>] = record
    assert text =~ ~r/^BIRTHDATE_/
  end

  test "keeps the credential and birth date rules through aggregates, expressions and aliases" do
    row = [1, ~D[1980-05-17], "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"]

    assert [[1, birth, "[secret]"]] =
             mask_query(
               "SELECT id, min(birth_date), coalesce(otp_secret, '') FROM customers GROUP BY id, otp_secret",
               ["id", "min", "coalesce"],
               [row]
             )

    assert birth =~ ~r/^BIRTHDATE_/

    assert [[1, birth, "[secret]"]] =
             mask_query(
               "SELECT id, birth_date AS dob, otp_secret AS mfa FROM customers",
               ["id", "dob", "mfa"],
               [row]
             )

    assert birth =~ ~r/^BIRTHDATE_/

    assert [["[secret]", "[secret]"]] =
             mask_query(
               "SELECT x, meta->>'otp_secret' FROM (SELECT otp_secret AS x, meta FROM customers) s",
               ["x", "?column?"],
               [["JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "JBSWY3DPEHPK3PXP"]]
             )

    assert [[birth, text]] =
             mask_query(
               "SELECT * FROM (SELECT min(birth_date), birth_date::text || ' r.' FROM customers) s",
               ["min", "?column?"],
               [[~D[1980-05-17], "1980-05-17 r."]]
             )

    assert birth =~ ~r/^BIRTHDATE_/
    assert text =~ ~r/^BIRTHDATE_[a-z2-7]{8} r\.$/
  end

  test "keeps counts, checks and unrelated columns of queries that read credentials" do
    assert [[2, false, "Faktura", ~D[2026-10-01]]] =
             mask_query(
               "SELECT count(otp_secret), otp_secret IS NULL AS missing, title, created_on " <>
                 "FROM customers WHERE birth_date > '1990-01-01' AND token <> '' GROUP BY 2, 3, 4",
               ["count", "missing", "title", "created_on"],
               [[2, false, "Faktura", ~D[2026-10-01]]]
             )

    assert [[~D[2026-10-01], "Faktura"]] =
             mask_query("SELECT * FROM invoices", ["created_on", "title"], [
               [~D[2026-10-01], "Faktura"]
             ])
  end

  test "treats columns it cannot trace as possibly credentials and birth dates" do
    assert [["[secret]", birth, 7]] =
             mask_query(
               "SELECT n, d, i FROM customers AS c(i, n, d)",
               ["n", "d", "i"],
               [["JBSWY3DPEHPK3PXP", ~D[1980-05-17], 7]]
             )

    assert birth =~ ~r/^BIRTHDATE_/

    assert [["[secret]"]] =
             mask_query("SELECT c::text FROM customers c", ["c"], [["(1,JBSWY3DPEHPK3PXP)"]])
  end

  test "applies column name rules to the fields of whole-row values" do
    config = Application.fetch_env!(:anonimized_mcp, AnonimizedMcp.Repo)

    conn =
      start_supervised!(
        {Postgrex, Keyword.take(config, [:hostname, :port, :username, :password, :database])}
      )

    Postgrex.transaction(conn, fn conn ->
      Postgrex.query!(
        conn,
        "CREATE TEMP TABLE customers (id uuid, name text, birth_date date, otp_secret text) ON COMMIT DROP",
        []
      )

      Postgrex.query!(
        conn,
        "INSERT INTO customers VALUES ('1b4e28ba-2fa1-11d2-883f-0016d3cca427', 'Jan Kowalski', " <>
          "'1980-05-17', 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')",
        []
      )

      sql = "SELECT c, array_agg(c) AS cs FROM customers c GROUP BY c"
      {:ok, query, result} = Postgrex.prepare_execute(conn, "", sql, [])
      {:ok, %{stmts: [%{stmt: statement}]}} = PgQuery.parse(sql)

      assert [[row, [row]]] =
               Masking.mask("composites", query.columns, query.result_types, result.rows,
                 lineage: Lineage.columns(statement, query.columns),
                 fields: Composites.fields(conn, query.result_oids, query.result_types)
               )

      assert ["1b4e28ba-2fa1-11d2-883f-0016d3cca427", name, birth, "[secret]"] = row
      assert name =~ ~r/^NAME_/
      assert birth =~ ~r/^BIRTHDATE_/
    end)
  end

  test "finds surnames in capitals inside lower-case text" do
    source = "capitals"
    t = [@text]
    [[name]] = Masking.mask(source, ["name"], t, [["Anna Kozłowska"]])
    assert [[note]] = Masking.mask(source, ["note"], t, [["Odbiór osobisty: KOZŁOWSKA"]])
    assert note =~ ~r/^Odbiór osobisty: NAME_[a-z2-7]{8}$/
    assert name =~ @alias

    text = "duplicate account merged into WÓJCIK"
    assert [[note]] = Masking.mask("capitals-fresh", ["note"], t, [[text]])
    assert note =~ ~r/^duplicate account merged into NAME_[a-z2-7]{8}$/

    assert [[note]] = Masking.mask(source, ["note"], t, [["Invoice FV/12/2026, NIP 5260250274"]])
    assert note =~ ~r/^Invoice FV\/12\/2026, NIP TAX_ID_[a-z2-7]{8}$/
  end

  test "matches known names in any capitalisation that starts with a capital" do
    source = "known-case"
    alias = Aliases.alias_for(source, "NAME", "Maja Wiśniewska")
    text = "wysłane do WIŚNIEWSKIEJ 17 maja, kontakt: MAJA WIŚNIEWSKA"

    # Byte offsets: WIŚNIEWSKIEJ at 12, "maja" at 29, MAJA WIŚNIEWSKA at 44.
    spans = Masking.known_spans(source, text)
    assert {12, 13, "NAME"} in spans
    assert {44, 16, {:alias, alias}} in spans
    refute Enum.any?(spans, &match?({29, _, _}, &1))

    assert [[note]] = Masking.mask(source, ["note"], [@text], [[text]])
    assert note =~ ~r/^wysłane do [A-Z]+_[a-z2-7]{8} 17 maja, kontakt: [A-Z]+_[a-z2-7]{8}$/
  end

  test "detects personal data in inet, tsvector and numeric values" do
    source = "types"
    Aliases.alias_for(source, "NAME", "Jan Kowalski")

    assert [[ip, net, lexemes, pesel, amount, interval]] =
             Masking.mask(
               source,
               ~w(ip net search pesel amount wait),
               List.duplicate(@text, 6),
               [
                 [
                   %Postgrex.INET{address: {83, 12, 45, 67}, netmask: nil},
                   %Postgrex.INET{address: {8193, 3512, 0, 0, 0, 0, 0, 0}, netmask: 32},
                   [
                     %Postgrex.Lexeme{word: "jan.kowalski@example.com", positions: [{3, nil}]},
                     %Postgrex.Lexeme{word: "kowalski", positions: [{2, nil}]},
                     %Postgrex.Lexeme{word: "faktura", positions: [{1, nil}]}
                   ],
                   Decimal.new("44051401359"),
                   Decimal.new("1230.00"),
                   %Postgrex.Interval{days: 3}
                 ]
               ]
             )

    assert ip =~ ~r/^IP_[a-z2-7]{8}$/
    assert net == "2001:db8::/32"
    assert [email, name, "faktura"] = lexemes
    assert email =~ ~r/^EMAIL_/ and name =~ ~r/^NAME_/
    assert pesel =~ ~r/^PESEL_/
    assert amount == "1230.00"
    assert interval =~ "days: 3"
  end

  test "keeps masking working with thousands of known names" do
    source = "many-names"

    for n <- 1..10_000 do
      surname = n |> Integer.digits(26) |> Enum.map(&(?a + &1)) |> List.to_string()
      Aliases.alias_for(source, "NAME", "Ewa Zieliń" <> surname)
    end

    Aliases.alias_for(source, "NAME", "Ewa Brzęczyszczykiewicz")

    assert [[note]] =
             Masking.mask(source, ["note"], [@text], [["Rozmowa z Brzęczyszczykiewiczem, 3 dni"]])

    assert note =~ ~r/^Rozmowa z NAME_[a-z2-7]{8}, 3 dni$/
  end

  test "matches declined short surnames of known names" do
    source = "short-names"
    Aliases.alias_for(source, "NAME", "Ewa Kot")
    Aliases.alias_for(source, "NAME", "Adam Mak")
    t = [@text]

    for {text, masked} <- [
          {"Rozmawiałem z Kotem, obiecał zapłacić.",
           ~r/^Rozmawiałem z NAME_[a-z2-7]{8}, obiecał/},
          {"Przekazano sprawę Kotowi.", ~r/^Przekazano sprawę NAME_[a-z2-7]{8}\.$/},
          {"Spotkanie u Makiem i u Kocie", ~r/u NAME_[a-z2-7]{8} i u NAME_[a-z2-7]{8}$/}
        ] do
      assert [[note]] = Masking.mask(source, ["note"], t, [[text]])
      assert note =~ masked, text
    end

    for text <- ["Mój kot śpi, kotek też.", "Kotlet z makiem"] do
      assert [[^text]] = Masking.mask(source, ["note"], t, [[text]])
    end
  end

  test "masks first names in file names, slugs and declined prose" do
    alias AnonimizedMcp.Masking.FirstNames

    for {text, names} <- [
          {"invoice_march_acme_marta_zielinska.pdf", ["marta", "zielinska"]},
          {"2024-07-tomek-fv.pdf", ["tomek"]},
          {"kamil/abc-12-fix-login", ["kamil"]},
          {"rozmowa z tomkiem o planie", ["tomkiem"]},
          {"Spotkanie z Kasią i Piotrem", ["Kasią", "Piotrem"]}
        ] do
      found = for {s, l, "NAME"} <- FirstNames.spans(text), do: binary_part(text, s, l)
      assert found == names, text
    end

    for text <- [
          "mark_sync_failed",
          "max_attempts reached",
          "Kawa różnych marek",
          "od 3 do 5 maja",
          "fix all-data sync_all_transactions",
          "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"
        ] do
      assert FirstNames.spans(text) == [], text
    end
  end

  test "aliases account numbers with a failed checksum in account columns" do
    for value <- ["12 3456 7890 1234 5678 9012 3456", "12-1234567-1234567890123456"] do
      assert [[account]] = mask(["seller_account_number"], [[value]])
      assert account =~ @alias, value
    end
  end

  test "aliases street lines in address columns and after a street prefix" do
    assert [[address]] = mask(["mail_address"], [["Kwiatowa 7/14\n00-001 Warszawa"]])
    refute address =~ "Kwiatowa"

    assert [{start, len, "ADDRESS"}] = Patterns.spans("dostawa na ul. Długa 12/3 jutro")
    assert binary_part("dostawa na ul. Długa 12/3 jutro", start, len) == "ul. Długa 12/3"
  end

  test "masks lines naming health care" do
    for text <- [
          "Gabinet Psychoterapii Dziecięcej",
          "Nadmorskie Centrum Zdrowia Psychi",
          "NIEPUBLICZNY GABINET LEKARSKI LEK. MED"
        ] do
      assert [{0, len, "SENSITIVE"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end

    assert [] = Patterns.spans("Poradnik dla turystów")
  end

  test "matches short known values only as whole words" do
    source = "whole-words-#{System.unique_integer([:positive])}"
    Aliases.alias_for(source, "NAME", "Inka")
    Aliases.alias_for(source, "ADDRESS", "Kraków")
    t = [@text]

    assert [["Opłata INKASO"]] = Masking.mask(source, ["note"], t, [["Opłata INKASO"]])

    assert [["Kraków. Spacerownik"]] =
             Masking.mask(source, ["note"], t, [["Kraków. Spacerownik"]])

    assert [[note]] = Masking.mask(source, ["note"], t, [["Dla Inka, pilne"]])
    assert note =~ ~r/^Dla NAME_[a-z2-7]{8}, pilne$/
  end

  test "keeps worker and exception names and short lower-case codes readable" do
    source = "technical-#{System.unique_integer([:positive])}"

    for name <- ~w(Workers SyncWorker Postgrex Kowalski McDonald),
        do: Aliases.alias_for(source, "NAME", name)

    error =
      "** (Oban.PerformError) MyApp.Billing.Workers.SyncWorker failed with %Postgrex.Error{}"

    texts = ["zal", "roz", "MyApp.Billing.Workers.SyncWorker", error]

    assert [^texts] = Masking.mask(source, ~w(a b c d), List.duplicate(@text, 4), [texts])

    for name <- ~w(ewa jan ala Jan.Kowalski.PDF McDonald.Smith) do
      assert [[masked]] = Masking.mask(source, ["name"], [@text], [[name]])
      assert masked =~ ~r/NAME_[a-z2-7]{8}/
    end
  end

  test "masks personal data in JSON keys and keeps ordinary keys" do
    assert [[prefs]] =
             mask(["prefs"], [[%{"jan.kowalski@example.com" => "owner", "invoice_id" => 42}]], [
               @json
             ])

    assert [{email, "owner"}, {"invoice_id", 42}] = Enum.sort_by(prefs, &elem(&1, 0))
    assert email =~ ~r/^EMAIL_/
  end

  test "aliases every text in name columns, whole and whatever the model thinks" do
    for {column, value} <- [
          {"surname", "Ng"},
          {"surname", "Bąk"},
          {"last_name", "Kowalska-Zielińska"},
          {"contact_lastName", "van der Berg"},
          {"surname_normalized", "O'Neill"},
          {"maiden_name", "Łukasiewicz"},
          {"surname", "kowalska"},
          {"surname", "KOWALSKA"},
          {"nazwisko", "De La Cruz"},
          {"imię", "José"},
          {"imiona", "Anna Maria"},
          {"given_names", "Anna Maria"},
          {"first_name", "Jean-Luc"},
          {"surnames", "kowalska"},
          {"last_names", "kowalska"},
          {"first_names", "annazzz"},
          {"nazwiska", "kowalska"},
          {"fname", "annazzz"},
          {"lname", "kowalska"}
        ] do
      source = "names-#{System.unique_integer([:positive])}"
      assert [[masked]] = Masking.mask(source, [column], [@text], [[value]])
      assert masked =~ @alias, "#{column} / #{value}"
    end
  end

  test "does not alias texts in columns that are not name parts" do
    for column <- ["name", "full_name", "company_name", "imiennik"] do
      source = "non-names-#{System.unique_integer([:positive])}"
      assert [[value]] = Masking.mask(source, [column], [@text], [["nieznane"]])
      assert value == "nieznane", column
    end

    # Plural name columns are covered, but a count in one stays a number.
    assert [[42]] =
             Masking.mask("non-names-count", ["surnames_count"], [@text], [[42]])
  end

  test "keeps blanks, nil, numbers, booleans, dates and uuids in name columns" do
    uuid = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"

    assert [[nil], [""], ["   "], [42], [true], [date], [^uuid]] =
             Masking.mask(
               "name-scalars",
               ["surname"],
               [@text],
               [[nil], [""], ["   "], [42], [true], [~D[2026-01-01]], [uuid]]
             )

    assert date == ~D[2026-01-01]

    dumped = Ecto.UUID.dump!(uuid)

    assert [[^uuid]] =
             Masking.mask("name-uuid", ["surname"], [{Postgrex.Extensions.UUID, nil}], [[dumped]])
  end

  test "lets credential and birth-date columns win over the name rule" do
    assert [["[secret]"]] = mask(["surname_token"], [["Kowalska"]])
    assert [[birth]] = mask(["birth_surname"], [["Kowalska"]])
    assert birth =~ ~r/^BIRTHDATE_[a-z2-7]{8}$/
  end

  test "gives a name column value the alias the model gives it in fresh free text" do
    source = "name-alias-#{System.unique_integer([:positive])}"

    # The free text is masked first, before the surname column is ever
    # seen, so the alias compared here comes from the model alone.
    assert [[note]] = Masking.mask(source, ["note"], [@text], [["Kontakt: Kowalska, pilne"]])
    assert [_, from_text] = Regex.run(~r/^Kontakt: (NAME_[a-z2-7]{8}), pilne$/, note)

    assert [[cell]] = Masking.mask(source, ["surname"], [@text], [["Kowalska"]])
    assert cell == from_text
  end

  test "aliases names in arrays, JSON values and composites" do
    assert [[array]] =
             Masking.mask("name-array", ["surname"], [@text], [
               [["Ng", nil, "", 42, "Bąk"]]
             ])

    assert [first, nil, "", 42, second] = array
    assert first =~ @alias and second =~ @alias

    assert [[prefs]] =
             Masking.mask(
               "name-json",
               ["prefs"],
               [@json],
               [
                 [
                   %{
                     "surname" => "Kowalski",
                     "surname_map" => %{"raw" => "Nowak", "n" => 3},
                     "nested" => %{
                       "last_name" => ["Wiśniewska", 7, nil, ""],
                       "first_name" => %{"value" => "Jan"}
                     },
                     "name" => "nieznane"
                   }
                 ]
               ]
             )

    assert prefs["surname"] =~ @alias
    assert prefs["surname_map"] == %{"raw" => prefs["surname_map"]["raw"], "n" => 3}
    assert prefs["surname_map"]["raw"] =~ @alias
    assert [nested_alias, 7, nil, ""] = prefs["nested"]["last_name"]
    assert nested_alias =~ @alias
    assert prefs["nested"]["first_name"]["value"] =~ @alias
    assert prefs["name"] == "nieznane"

    assert [[record]] =
             Masking.mask(
               "name-composite",
               ["person"],
               [@text],
               [[{"Kowalska", "zwykły tekst", {"Jan", 5}}]],
               fields: [
                 {:record,
                  [
                    {"surname", nil},
                    {"note_text", nil},
                    {"person", {:record, [{"first_name", nil}, {"age", nil}]}}
                  ]}
               ]
             )

    assert [surname, "zwykły tekst", [first_name, 5]] = record
    assert surname =~ @alias and first_name =~ @alias
  end

  test "follows lineage to aliases, functions and JSON keys, but not unknown lineage" do
    assert [[alias1, alias2, alias3]] =
             mask_query(
               "SELECT surname AS s, upper(last_name) AS u, data->>'surname' AS x FROM people",
               ["s", "u", "x"],
               [["Kowalska", "NOWAK", "Wiśniewska"]]
             )

    for aliased <- [alias1, alias2, alias3], do: assert(aliased =~ @alias)

    assert [["[secret]"]] =
             mask_query("SELECT n FROM people AS p(n)", ["n"], [["Kowalska"]])
  end

  test "aliases junk in the name cell without masking ordinary words elsewhere" do
    source = "junk-names-#{System.unique_integer([:positive])}"

    assert [[test_cell, brak_cell, test_note, brak_note]] =
             Masking.mask(
               source,
               ["surname", "surname", "note", "note"],
               List.duplicate(@text, 4),
               [
                 ["test", "brak", "test", "to jest brak danych"]
               ]
             )

    assert test_cell =~ @alias and brak_cell =~ @alias
    assert test_note == "test"
    assert brak_note == "to jest brak danych"

    assert [[later_test, later_brak]] =
             Masking.mask(source, ["note", "note"], [@text, @text], [["test", "brak"]])

    assert later_test == "test" and later_brak == "brak"
  end

  test "still finds a real capitalised surname elsewhere after the name column" do
    source = "real-surname-#{System.unique_integer([:positive])}"
    assert [[_cell]] = Masking.mask(source, ["surname"], [@text], [["Kowalska"]])

    assert [[note]] = Masking.mask(source, ["note"], [@text], [["Rozmowa z Kowalską"]])
    assert note =~ ~r/^Rozmowa z NAME_[a-z2-7]{8}$/
  end

  test "masks a name-shaped surname in other columns of the same result" do
    source = "same-result-#{System.unique_integer([:positive])}"

    assert [[cell, note]] =
             Masking.mask(source, ["surname", "note"], [@text, @text], [
               ["Kowalska", "Umowa z Kowalską"]
             ])

    assert cell =~ @alias
    assert note =~ ~r/^Umowa z NAME_[a-z2-7]{8}$/
  end

  test "does not spread sentences or ordinary words pulled into name columns" do
    source = "no-spread-#{System.unique_integer([:positive])}"

    mask_lineage = fn column, lineage, value ->
      [[masked]] =
        Masking.mask(source, [column], [@text], [[value]], lineage: [lineage])

      masked
    end

    # A sentence built from a surname and a note, a CASE label, and
    # placeholder phrases: all aliased whole in their own cell...
    assert mask_lineage.("x", ["last_name", "note"], "Kowalska: uwaga, pilne") =~ @alias
    assert mask_lineage.("x", ["surname"], "present") =~ @alias
    assert mask_lineage.("surname", [], "Nie podano") =~ @alias
    assert mask_lineage.("surname", [], "do uzupełnienia") =~ @alias
    assert mask_lineage.("surname", [], "Podano") =~ @alias
    assert mask_lineage.("surname", [], "Dane") =~ @alias

    # ...but their ordinary words stay readable in later queries.
    assert Masking.mask(source, ["note"], [@text], [
             ["present"],
             ["podano"],
             ["uwaga"],
             ["pilne"],
             ["uzupełnienia"],
             ["dane"]
           ]) ==
             [["present"], ["podano"], ["uwaga"], ["pilne"], ["uzupełnienia"], ["dane"]]
  end

  test "keeps a non-name-shaped alias resolvable until it is registered as known" do
    source = "upgrade-#{System.unique_integer([:positive])}"

    assert [[cell]] = Masking.mask(source, ["surname"], [@text], [["missing"]])
    assert cell =~ @alias
    assert {:ok, %{canonical: "missing", known: false}} = Aliases.lookup(source, cell)
    refute {"missing", cell, "NAME"} in Aliases.known(source)

    assert [["missing"]] = Masking.mask(source, ["note"], [@text], [["missing"]])

    # Registration the normal way (as the model does) promotes the same
    # alias to known and invalidates the cached matchers.
    assert Aliases.alias_for(source, "NAME", "missing") == cell
    assert {"missing", cell, "NAME"} in Aliases.known(source)
    assert {:ok, %{known: true}} = Aliases.lookup(source, cell)
    assert [[cell]] == Masking.mask(source, ["note"], [@text], [["missing"]])
  end

  test "masks short name values local to this result in other columns" do
    source = "local-ng-#{System.unique_integer([:positive])}"

    assert [[cell, note]] =
             Masking.mask(source, ["surname", "note"], [@text, @text], [["NG", "NG"]])

    assert cell =~ @alias
    assert note == cell
  end

  test "matches local values exactly, case-sensitively under four characters" do
    token = "NAME_abc12345"
    source = "local-case-#{System.unique_integer([:positive])}"
    local = [local_values: [{"Ng", token}]]

    assert [[^token]] = Masking.mask(source, ["x"], [@text], [["Ng"]], local)
    assert [["NG"]] = Masking.mask(source, ["x"], [@text], [["NG"]], local)
    assert [["xNg"]] = Masking.mask(source, ["x"], [@text], [["xNg"]], local)
  end

  test "matches local values of four or more characters in any case, whole words" do
    token = "NAME_abc12345"
    source = "local-long-#{System.unique_integer([:positive])}"
    local = [local_values: [{"testing", token}]]

    assert [[^token]] = Masking.mask(source, ["x"], [@text], [["TESTING"]], local)
    assert [["atesting"]] = Masking.mask(source, ["x"], [@text], [["atesting"]], local)
  end

  test "follows camelCase lineage names and Polish JSON keys" do
    assert [[family, contact, polish]] =
             mask_query(
               "SELECT \"familyName\" AS x, \"contactLastName\" AS y, data->>'imię' AS z FROM people",
               ["x", "y", "z"],
               [["kowalska", "nowak", "wisniewska"]]
             )

    for aliased <- [family, contact, polish], do: assert(aliased =~ @alias)
  end

  test "aliases name-shaped JSON keys in name columns" do
    assert [[map]] =
             Masking.mask("name-keys", ["surname"], [@json], [
               [%{"Kowalską" => 1, "note" => 2}]
             ])

    assert [key, "note"] = Enum.sort(Map.keys(map))
    assert key =~ @alias
    assert map[key] == 1 and map["note"] == 2
  end

  test "lets secret rules win over name aliases in the same tree" do
    assert [[map]] =
             Masking.mask(
               "secret-over-name",
               ["x"],
               [@json],
               [[%{"surname" => "abc"}]],
               lineage: [["otp_secret"]]
             )

    assert map == %{"surname" => "[secret]"}

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
    assert [["[secret]"]] = mask(["surname"], [[jwt]])
  end

  test "does not let a very long name cell break later queries" do
    source = "long-name-#{System.unique_integer([:positive])}"
    long = String.duplicate("A", 70_000)

    assert [[cell]] = Masking.mask(source, ["surname"], [@text], [[long]])
    assert cell == "[secret]"
    assert [["zwykły tekst"]] = Masking.mask(source, ["note"], [@text], [["zwykły tekst"]])
  end

  test "scrubs local values from error text" do
    token = "NAME_abc12345"

    assert Masking.scrub("scrub-local", "błąd przy ng!", local_values: [{"ng", token}]) ==
             "błąd przy #{token}!"
  end

  test "leaves texts without letters in name columns to normal detection" do
    assert [["-"]] = mask(["surname"], [["-"]])

    assert [[pesel]] =
             Masking.mask("no-letters", ["surname"], [@text], [[Decimal.new("44051401359")]])

    assert pesel =~ ~r/^PESEL_[a-z2-7]{8}$/
  end

  test "a wider detection wins over a local surname inside it" do
    source = "wider-iban-#{System.unique_integer([:positive])}"

    assert [[cell, note]] =
             Masking.mask(source, ["surname", "note"], [@text, @text], [
               ["PL", "PL61109010140000071219812874"]
             ])

    assert cell =~ @alias
    assert note =~ ~r/^IBAN_[a-z2-7]{8}$/
    refute note =~ "6110901014"

    jwt = "eyJabc.NG.signaturepart"

    assert [[_cell, jwt_note]] =
             Masking.mask(source, ["surname", "note"], [@text, @text], [["NG", jwt]])

    assert jwt_note == "[secret]"
  end

  test "a wider e-mail detection wins over a local surname inside it" do
    source = "wider-email-#{System.unique_integer([:positive])}"

    assert [[_cell, note]] =
             Masking.mask(source, ["surname", "note"], [@text, @text], [
               ["Nowak", "nowak@example.com"]
             ])

    assert note =~ ~r/^EMAIL_[a-z2-7]{8}$/
  end

  test "leaves digit-only name cells to the account rule" do
    assert [[masked]] =
             Masking.mask(
               "account-name-#{System.unique_integer([:positive])}",
               [
                 "surname_account_number"
               ],
               [@text],
               [["1234567890123"]]
             )

    assert masked =~ ~r/^IBAN_[a-z2-7]{8}$/
  end

  test "follows a camelCase surname with a glued suffix" do
    assert [[masked]] =
             mask_query(~s(SELECT "surnameNormalized" AS x FROM people), ["x"], [["Kowalska"]])

    assert masked =~ @alias
  end

  test "follows camelCase suffixes in JSON keys and column labels" do
    assert [[family]] =
             mask_query("SELECT data->>'familyNameNormalized' AS x FROM people", ["x"], [
               ["Kowalska"]
             ])

    assert family =~ @alias

    assert [[raw]] =
             mask_query(~s(SELECT "lastNameRaw" AS x FROM people), ["x"], [["Nowak"]])

    assert raw =~ @alias
  end

  test "a TAX_ literal before an ID alias still resolves" do
    alias = Aliases.alias_for("test", "ID", "XYZ")
    query = "SELECT 'TAX_" <> alias <> "_kopia.pdf'"

    assert {:ok, "SELECT $1", ["TAX_XYZ_kopia.pdf"], _pairs} =
             AnonimizedMcp.Gateway.Literals.substitute(query, "test")
  end

  test "an alias token after a Unicode letter is not an alias" do
    assert Regex.match?(Aliases.pattern(), "NAME_abcdefgh")
    assert Regex.match?(Aliases.pattern(), "see NAME_abcdefgh.")
    # Underscores are boundaries: an alias in a file name still counts.
    assert Regex.match?(Aliases.pattern(), "faktura_NAME_abcdefgh_kopia.pdf")
    # A preceding code is not part of the alias type.
    assert Regex.run(Aliases.pattern(), "FV_KSEF_abcdefgh_kopia.pdf") == ["KSEF_abcdefgh"]
    refute Regex.match?(Aliases.pattern(), "ŁNAME_abcdefgh")
    refute Regex.match?(Aliases.pattern(), "xNAME_abcdefgh")
  end

  test "trims padding before the secret limit in name cells" do
    source = "padded-secret-#{System.unique_integer([:positive])}"
    jwt = "eyJabc123.def456.ghi789"
    padded = String.duplicate(" ", 4096) <> jwt

    assert [[masked]] = Masking.mask(source, ["surname"], [@text], [[padded]])
    assert masked == "[secret]"
    refute Enum.any?(Aliases.known(source), fn {canonical, _, _} -> canonical == jwt end)

    long = String.duplicate("Kowalska ", 600)

    assert [["[secret]"]] = Masking.mask(source, ["surname"], [@text], [[long]])
  end

  test "bounds name shapes and matcher words by bytes" do
    source = "byte-limits-#{System.unique_integer([:positive])}"
    marked = "A" <> String.duplicate("\u0301", 40_000)

    assert [[masked]] = Masking.mask(source, ["surname"], [@text], [[marked]])
    assert masked == "[secret]"
    assert [["zwykły tekst"]] = Masking.mask(source, ["note"], [@text], [["zwykły tekst"]])
  end

  test "keeps compiling with a thousand 64-byte surnames in one source" do
    source = "many-surnames-#{System.unique_integer([:positive])}"

    encode = fn i ->
      digits = Integer.digits(i, 26)
      digits = List.duplicate(0, max(0, 3 - length(digits))) ++ digits
      Enum.map_join(digits, fn digit -> <<digit + ?a>> end)
    end

    surnames = for i <- 1..1000, do: "Kowalsk" <> encode.(i) <> String.duplicate("z", 54)
    assert Enum.all?(surnames, &(byte_size(&1) == 64))
    assert length(Enum.uniq(surnames)) == 1000

    assert [masked] =
             Masking.mask(
               source,
               List.duplicate("surname", 1000),
               List.duplicate(@text, 1000),
               [surnames]
             )

    assert Enum.all?(masked, &(&1 =~ @alias))
    assert length(Enum.uniq(masked)) == 1000

    first = hd(surnames)

    assert [[note]] =
             Masking.mask(source, ["note"], [@text], [["kontakt: #{first}"]])

    assert note == "kontakt: #{hd(masked)}"
  end

  test "prefers the exact spelling when surnames differ only by case" do
    source = "case-surnames-#{System.unique_integer([:positive])}"

    assert [[nowak, upper, note]] =
             Masking.mask(source, ["surname", "last_name", "note"], [@text, @text, @text], [
               ["Nowak", "NOWAK", "Nowak"]
             ])

    assert nowak =~ @alias and upper =~ @alias
    assert nowak != upper
    assert note == nowak
  end

  test "does not replace the surname prefix inside an alias token" do
    source = "alias-prefix-#{System.unique_integer([:positive])}"

    assert [[iban]] =
             Masking.mask(source, ["account_number"], [@text], [["1234567890123"]])

    assert iban =~ ~r/^IBAN_[a-z2-7]{8}$/

    assert [[cell, note]] =
             Masking.mask(source, ["surname", "note"], [@text, @text], [["IBAN", iban]])

    assert cell =~ @alias
    assert note == iban
  end

  test "still masks a known surname in text that only looks like an alias token" do
    source = "alias-lookalike-#{System.unique_integer([:positive])}"
    Masking.mask(source, ["surname"], [@text], [["Kowalski"]])

    # The local value is the second path: the surname cell of the same result.
    for {names, row} <- [
          {["note"], ["KOWALSKI_umowapdf"]},
          {["note", "surname"], ["KOWALSKI_umowapdf", "Kowalski"]}
        ] do
      [[note | _]] = Masking.mask(source, names, Enum.map(names, fn _ -> @text end), [row])
      refute note =~ ~r/kowalski/i
    end
  end

  test "a one-letter name cell does not become a local value" do
    source = "one-letter-#{System.unique_integer([:positive])}"

    assert [[cell, note]] =
             Masking.mask(source, ["surname", "note"], [@text, @text], [["A", "A"]])

    assert cell =~ @alias
    assert note == "A"
    assert [["A"]] = Masking.mask(source, ["note"], [@text], [["A"]])

    token = "NAME_abc12345"

    assert [[^token]] =
             Masking.mask(source, ["note"], [@text], [["A"]], local_values: [{"A", token}])
  end
end
