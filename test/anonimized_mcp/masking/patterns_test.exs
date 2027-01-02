defmodule AnonimizedMcp.Masking.PatternsTest do
  use ExUnit.Case, async: true

  alias AnonimizedMcp.Masking.{Identifiers, Patterns}

  test "masks Luhn-valid payment cards, contiguous or grouped" do
    for text <- [
          "4111111111111111",
          "4111 1111 1111 1111",
          "4111-1111-1111-1111",
          "5555555555554444",
          "378282246310005",
          "3782 822463 10005"
        ] do
      assert [{0, len, "CARD"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end

    assert [{6, 16, "CARD"}] = Patterns.spans("karta 4111111111111111.")
    # Not Luhn-valid, a millisecond timestamp, an EAN-13 barcode, a migration version.
    assert [] = Patterns.spans("4111111111111112")
    assert [] = Patterns.spans("1729245600000 5901234123457")
    refute Identifiers.card?("20241018120004")
  end

  test "masks Polish phone numbers written without '+', after PESEL" do
    for text <- ["48601234567", "0048601234567", "tel. 48601234567"] do
      assert [{_, _, "PHONE"}] = Patterns.spans(text), text
    end

    assert [{0, 11, "PESEL"}] = Patterns.spans("48010112340")
    assert [{0, 12, "PHONE"}] = Patterns.spans("+48601234567")
  end

  test "masks Polish ID card and passport numbers with a valid check digit" do
    for text <-
          ~w(ABA300000 ABS123456 EK1234567 EA1234567 CC7999486) ++
            ["ABS 123456", "ZS 0123456"] do
      assert [{0, len, "ID"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end

    assert [{36, 9, "ID"}] = Patterns.spans("Weryfikacja tożsamości: nr dowodu ABS123456")
    assert [] = Patterns.spans("DEF654321 AB9876543 ABA300001 INV123456")
  end

  test "finds digit identifiers in file names and keys" do
    for {text, span} <- [
          {"skan_44051401359.pdf", {5, 11, "PESEL"}},
          {"umowa_44051401359_podpisana.pdf", {6, 11, "PESEL"}},
          {"44051401359_2", {0, 11, "PESEL"}},
          {"44051401359-1", {0, 11, "PESEL"}},
          {"faktura_5261040828.pdf", {8, 10, "TAX_ID"}},
          {"PL5261040828-korekta.xml", {0, 12, "TAX_ID"}},
          {"regon_123456785.pdf", {6, 9, "REGON"}}
        ] do
      assert [^span] = Patterns.spans(text), text
    end

    assert [{0, 13, "TAX_ID"}] = Patterns.spans("526-104-08-28")
  end

  test "digit identifiers still need a checksum and a non-alphanumeric boundary" do
    assert [] = Patterns.spans("skan_44051401358.pdf")
    assert [] = Patterns.spans("a44051401359 440514013590 x5261040828")
    # A REGON-valid migration version.
    assert Identifiers.regon?("20241018120002")
    assert [] = Patterns.spans("20241018120002_create_users.exs")
    assert [] = Patterns.spans("1b4e28ba-2fa1-11d2-883f-0016d3cca427")
  end

  test "masks full and compressed IPv6 addresses" do
    for text <- ["2001:0db8:85a3:0000:0000:8a2e:0370:7334", "2a02:a311:4c3::1", "2001:db8::1"] do
      assert [{0, len, "IP"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end

    assert [] = Patterns.spans("::1 at 10:30 and 10:30:45, Foo::Bar, '1'::bigint, x::text")
  end

  test "Polish document check digits follow the official weights" do
    assert Identifiers.id_card?("ABA300000")
    assert Identifiers.id_card?("ABS 123456")
    refute Identifiers.id_card?("ABA400000")
    refute Identifiers.id_card?("AB1300000")
    assert Identifiers.passport?("CC7999486")
    refute Identifiers.passport?("CC8999486")
    refute Identifiers.passport?("C17999486")
  end

  test "masks Polish plates and VINs whole, whatever surrounds them" do
    for text <-
          ~w(WA12345 KR7XY12 WPIA123) ++
            ["WA 12345", "KR 7XY12", "WPI A123", "GD 5K7P9", "PO 9AB12"] do
      assert [{0, len, "ID"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end

    assert [{8, 8, "ID"}] = Patterns.spans("nr rej. KR 7XY12")
    assert [{0, 17, "ID"}] = Patterns.spans("1HGCM82633A004352")
    assert [{11, 17, "ID"}] = Patterns.spans("numer VIN: 1HGCM82633A004352")
    assert [] = Patterns.spans("ORD1234 FV/2024/03/117 DE1234 SE1234 FR2 WA1234")
  end

  test "plates and VINs do not mask inside UUIDs, random tokens or VAT numbers" do
    assert [] = Patterns.spans("DEF12345-2fa1-41d2-883f-0016d3cca427")
    assert [{0, 29, :secret}] = Patterns.spans("aBcDeFgHiJ_WA12345_kLmNoPqRsT")
    assert [{0, 7, "TAX_ID"}] = Patterns.spans("RO12345")
    assert [] = Patterns.spans("PLN 12345.67 ORD12345 ABCDEF123456789AB")
  end

  test "plates need a real distinguishing mark; separators and lower case by context" do
    for text <- [
          "WPI 12345",
          "WPI 1234A",
          "WPI 123AB",
          "WA-12345",
          "WA  12345",
          "KR-7XY12",
          "PO 12345",
          "WZ 12345",
          "W0 AUTO1",
          "W0AUTO1"
        ] do
      assert [{0, len, "ID"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end

    # FV, ORD and PLN are not distinguishing marks; DE is not one either.
    assert [] = Patterns.spans("FV 12345/2026 PLN 12345.67 ORD12345 DE12345 SE1234")
    # Lower-case plates count next to the words that name them.
    assert [{8, 7, "ID"}] = Patterns.spans("nr rej. kr7xy12")
    assert [{7, 7, "ID"}] = Patterns.spans("pojazd wa12345")
    assert [] = Patterns.spans("kr7xy12")
  end

  test "VINs with a check digit or by the word VIN, also lower-case" do
    # Letter ending, valid check digit at position 9.
    assert [{0, 17, "ID"}] = Patterns.spans("1HGCM82623A00435X")
    assert [{4, 17, "ID"}] = Patterns.spans("vin 1hgcm82633a00435x")
    assert [] = Patterns.spans("1HGCM82633A00435X")
  end

  test "review regressions: individual plates, secret priority, VIN case, context words" do
    for text <- ["W0 KOT", "W0 AUTO", "W0 ANNA", "W0 ABC12", "W0 AUTO1"] do
      assert [{0, len, "ID"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end

    assert [] = Patterns.spans("STARTER1")
    assert [] = Patterns.spans("KRA 2024")

    secret = "aBcDeFgHiJ+WPI-12345+kLmNoPqRsT"
    n = byte_size(secret)
    assert [{0, ^n, :secret}] = Patterns.spans(secret)

    assert [] = Patterns.spans("1hgcm82633a004352")
    assert [{4, 17, "ID"}] = Patterns.spans("vin 1hgcm82633a004352")
    assert [] = Patterns.spans("rejected kr7xy12")
    assert [] = Patterns.spans("saving 1hgcm82633a00435x")
    assert [{0, 7, "ID"}] = Patterns.spans("kr7xy12 (nr rej.)")
    assert [{0, 17, "ID"}] = Patterns.spans("1hgcm82633a00435x (VIN)")
  end

  test "second review regressions: labels, priority, digit position, cut context" do
    # A secret inside a named sensitive line or an email address does not
    # stop the whole line/address from being masked.
    line = "Poradnia psychiatryczna: aBcDeFgHiJ+WPI-12345+kLmNoPqRsT"
    n = byte_size(line)
    assert [{0, ^n, "SENSITIVE"}] = Patterns.spans(line)
    email = "JanKowalski123456789012345@example.com"
    m = byte_size(email)
    assert [{0, ^m, "EMAIL"}] = Patterns.spans(email)

    # A label after one value that names the next identifier does not
    # mask the value before it.
    assert [{22, 8, "ID"}] = Patterns.spans("kod: po12345; nr rej. WA 12345")
    assert [{30, 17, "ID"}] = Patterns.spans("hash: abcdef123456789ab; VIN: 1HGCM82633A004352")

    # Full label forms count, look-alikes swallowed by a rejected
    # candidate are retried, misplaced digits are not an individual plate,
    # and a trigger cut by the context window does not count.
    assert [{17, 7, "ID"}] = Patterns.spans("nr rejestracyjny kr7xy12")
    assert [{7, 5, "ID"}] = Patterns.spans("nr rej w0kot")
    assert [{4, 5, "ID"}] = Patterns.spans("KOD W0KOT")
    assert [] = Patterns.spans("W0 A1BCD")
    assert [] = Patterns.spans("kr7xy12" <> String.duplicate(" ", 29) <> "rejected")
  end

  test "long text with many rejected candidates stays correct" do
    filler = String.duplicate("FV12345 kr7xy12\n", 12_000)
    text = filler <> " nr rej. kr7xy12 " <> String.duplicate("FV12345 kr7xy12\n", 12_000)
    at = byte_size(filler) + 9
    assert [{^at, 7, "ID"}] = Patterns.spans(text)
  end

  test "retry slice aligned to a character boundary does not raise" do
    assert [{4, 5, "ID"}] = Patterns.spans("KOD W0KOT" <> String.duplicate(" ", 58) <> "\u0105")
  end

  test "a following identifier with its own label does not steal the bracketed label" do
    text = "1hgcm82633a004352 (VIN)\nNumer rejestracyjny samochodu: WA 12345"
    assert [{0, 17, "ID"}, {55, 8, "ID"}] = Patterns.spans(text)
  end

  test "non-breaking spaces separate a plate mark from its serial" do
    assert [{0, 9, "ID"}] = Patterns.spans("WA\u00A012345")
    assert [{0, 10, "ID"}] = Patterns.spans("WA\u202F12345")
    assert [{8, 9, "ID"}] = Patterns.spans("nr rej. wa\u00A012345")
  end

  test "a full label ending exactly at the context window edge counts" do
    text = "kr7xy12" <> String.duplicate(" ", 125) <> "rej. koniec"
    assert [{0, 7, "ID"}] = Patterns.spans(text)
  end

  test "random texts around rejected candidates never raise and spans sit on character boundaries" do
    :rand.seed(:exsss, {1, 2, 3})

    tokens = [
      "FV12345",
      "KOD",
      "kr7xy12",
      "WA12345",
      "\u0105\u0107\u0119",
      "\u0142\u0144\u015B",
      "rej.",
      " ",
      "\n",
      "\u00A0",
      "12345",
      "W0KOT"
    ]

    for _ <- 1..200 do
      text = Enum.map_join(1..40, fn _ -> Enum.random(tokens) end)

      boundaries =
        text
        |> String.graphemes()
        |> Enum.scan(0, fn g, acc -> acc + byte_size(g) end)
        |> MapSet.new()

      spans = Patterns.spans(text)

      for {start, len, _type} <- spans do
        assert start == 0 or MapSet.member?(boundaries, start)
        assert MapSet.member?(boundaries, start + len) or start + len == byte_size(text)
        assert String.valid?(binary_part(text, start, len))
      end
    end
  end

  test "a label covers its whole segment, whole label words only" do
    # A bracketed label after a VIN does not lose it to the next line.
    assert [{0, 17, "ID"}, {24, 9, "ID"}] =
             Patterns.spans("1hgcm82633a004352 (VIN)\nWA\u00A012345 (nr rej.)")

    # A label before a list covers every plate in the segment.
    assert [{8, 9, "ID"}, {19, 7, "ID"}] =
             Patterns.spans("nr rej. WA\u00A012345, kr54321")

    assert [{8, 8, "ID"}, {18, 7, "ID"}] = Patterns.spans("nr rej. WA 12345, kr54321")

    assert [{22, 7, "ID"}, {31, 7, "ID"}, {41, 7, "ID"}] =
             Patterns.spans("numery rejestracyjne: wa12345, kr54321 i po98765")

    # A plate after a conjunction is not swallowed by the word before it.
    assert [{0, 8, "ID"}, {14, 5, "ID"}] = Patterns.spans("WA 12345 LUB\u00A0W0KOT")

    # A label in the next segment does not reach back across the semicolon.
    assert [{32, 8, "ID"}] = Patterns.spans("kod: po12345; nr rejestracyjny: WA 12345")
  end

  test "segment lists stay ended and ignore other kinds in between" do
    # A broken list does not restart after the token that broke it.
    assert [{5, 7, "ID"}] = Patterns.spans("rej. wa12345 kod kr54321, po98765")
    # A bracketed label covers only the candidate right before it,
    # whatever its kind; a VIN inside a plate list does not break it.
    assert [] = Patterns.spans("1hgcm82633a004352 wa12345 (VIN)")

    assert [{5, 7, "ID"}, {33, 7, "ID"}] =
             Patterns.spans("rej. wa12345, 1hgcm82633a004352, kr54321")

    # A rejected letter+digit head that is no real mark hides nothing.
    assert [{3, 5, "ID"}] = Patterns.spans("H0 W0KOT")
    assert [] = Patterns.spans("W0 A1BCD")
    # Label words end at digits too, and a carriage return ends a segment.
    assert [] = Patterns.spans("rejestracyjny123 kr54321")
    assert [] = Patterns.spans("rej.\rkr54321")
  end

  test "masks KSeF numbers whole, without requiring checksums" do
    # Invented numbers: a sequential NIP whose checksum happens to hold
    # (1234567802), a sequential one whose checksum fails (1234567890),
    # the placeholder NIP from the Ministry's example (1111111111) and a
    # CRC-8 tail that does not check out, in both dash variants.
    for text <- [
          "1234567802-20260115-A1B2C3D4E5F6-AB",
          "1234567802-20260115-A1B2C3-D4E5F6-AB",
          "1234567802-20260115-a1b2c3d4e5f6-ab",
          "1111111111-20260115-A1B2C3D4E5F6-AB",
          "1234567890-20260115-A1B2C3D4E5F6-AB",
          "M123456789-20260115-A1B2C3D4E5F6-AB",
          "XYZ1234567-20260115-A1B2C3D4E5F6-AB",
          "1234567802-IZ202601-A1B2C3D4E5F6-AB"
        ] do
      assert [{0, len, "KSEF"}] = Patterns.spans(text), text
      assert len == byte_size(text), text
    end
  end

  test "masks KSeF numbers in text, URLs and file names, whole" do
    ksef = "1234567802-20260115-A1B2C3D4E5F6-AB"

    for text <- [
          "error for invoice #{ksef} today",
          "\"#{ksef}\"",
          "\\\"#{ksef}\\\"",
          "https://example.com/invoices/#{ksef}/pdf",
          "faktura_#{ksef}_kopia.pdf",
          "faktura_#{ksef}",
          "?ksef=#{ksef}",
          "?ksefNumber1=#{ksef}",
          "FV_2026_#{ksef}_kopia",
          "#{ksef}.xml",
          "plik-#{ksef}-korekta.xml",
          "_#{ksef}_"
        ] do
      assert [{start, len, "KSEF"}] = Patterns.spans(text), text
      assert binary_part(text, start, len) == ksef, text
    end

    # Inside a longer random token the whole token stays a secret, so
    # its random prefix is not left readable next to the alias.
    sample = "aBcDeFgHiJkLmNoPqRsTuVwX1234_" <> "1234567802-20260115-A1B2C3D4E5F6-AB"
    assert [{0, len, :secret}] = Patterns.spans(sample)
    assert len == byte_size(sample)

    # A secret candidate that loses to an e-mail at its tail must not
    # take the KSeF number with it.
    text = "ksef=#{ksef}=jan@example.com"

    assert Enum.any?(Patterns.spans(text), fn {s, l, type} ->
             type == "KSEF" and binary_part(text, s, l) == ksef
           end)

    # A bcrypt-shaped secret containing the number stays a secret whole.
    sample = "$2b$12$prefix:aBcDeFgHiJkLmNoPqRsTuVwX1234:" <> ksef
    n = byte_size(sample)
    assert [{0, ^n, :secret}] = Patterns.spans(sample)

    # An IBAN-shaped prefix that borrows the number's NIP digits
    # overlaps the number partially: the union is masked whole, typed
    # KSEF, so neither side stays readable.
    iban_ksef = "DE62 3704 0044 " <> ksef
    assert [{0, len, "KSEF"}] = Patterns.spans(iban_ksef)
    assert len == byte_size(iban_ksef)

    other = "1234567802-20260115-A1B2C3-D4E5F6-AB"
    text = "#{ksef}, a potem #{other}"
    spans = Patterns.spans(text)
    assert length(spans) == 2
    assert Enum.all?(spans, fn {_, _, type} -> type == "KSEF" end)
    assert binary_part(text, elem(Enum.at(spans, 1), 0), elem(Enum.at(spans, 1), 1)) == other
    # Two numbers in one token: both keep their KSEF span.
    text = "faktura_#{ksef}_#{ksef}"
    spans = Patterns.spans(text)
    assert length(spans) == 2
    assert Enum.all?(spans, fn {_, _, type} -> type == "KSEF" end)

    # A password hash in front of a number is credential material on
    # its own, so the whole hash stays a secret even without capitals.
    hash = "$2b$12$" <> String.duplicate("a", 53) <> ":" <> ksef
    n = byte_size(hash)
    assert [{0, ^n, :secret}] = Patterns.spans(hash)

    # A long hex run in front of a number is material too, not a label.
    hex = "token=01deadbeef01deadbeef01deadbeef01_" <> ksef
    n = byte_size(hex)
    assert [{0, ^n, :secret}] = Patterns.spans(hex)

    # A card number glued to a random token overlaps it partially: the
    # union stays a secret, so no card digits survive next to it.
    glued = "4111 1111 1111 1111-aBcDeFgHiJkLmNoPqRsTuVwX1234"
    n = byte_size(glued)
    assert [{0, ^n, :secret}] = Patterns.spans(glued)

    # A random token glued to an e-mail at its tail: the union masks
    # the token's random prefix as well, not only the address.
    glued = "aBcDeFgHiJkLmNoPqRsTuVwX1234_#{ksef}=jan@example.com"
    n = byte_size(glued)
    assert [{0, ^n, "EMAIL"}] = Patterns.spans(glued)
  end

  test "remove_overlaps merges many overlapping pairs and a chain in linear time" do
    pairs = fn m ->
      Enum.flat_map(0..(m - 1), fn i -> [{i * 100, 50, "IBAN"}, {i * 100 + 30, 40, :secret}] end)
    end

    assert [{0, 70, :secret}, {100, 70, :secret}] = Patterns.remove_overlaps(pairs.(2))

    # Warm up, then time each size once: merging m disjoint pairs must
    # stay linear in m, not quadratic in the number of merges.
    _ = Patterns.remove_overlaps(pairs.(50))

    # Median of five runs per size, so one scheduler hiccup cannot
    # fail a correct implementation.
    medians =
      for m <- [250, 1000, 4000] do
        {_us, result} =
          :timer.tc(fn -> Patterns.remove_overlaps(pairs.(m)) end)

        assert length(result) == m
        assert {m * 100 - 100, 70, :secret} == List.last(result)

        times =
          for _ <- 1..5, do: elem(:timer.tc(fn -> Patterns.remove_overlaps(pairs.(m)) end), 0)

        {m, times |> Enum.sort() |> Enum.at(2)}
      end

    [{250, t250}, {1000, _t1000}, {4000, t4000}] = medians
    assert t4000 < 1_000_000
    assert t4000 < t250 * 80

    # A chain where each span overlaps the next merges into one union.
    chain =
      Enum.map(0..999, fn i ->
        {i * 30, 40, if(rem(i, 2) == 0, do: "IBAN", else: :secret)}
      end)

    {us, result} = :timer.tc(fn -> Patterns.remove_overlaps(chain) end)
    len = 999 * 30 + 40
    assert [{0, ^len, :secret}] = result
    assert us < 1_000_000
  end

  test "a secret or KSeF number fully covered by kept spans does not merge its group" do
    # The bcrypt-shaped span is covered by the PROFILE span and the
    # JWT span together, so both keep their own masking instead of
    # being folded into one PROFILE alias.
    text = "https://github.com/$2b$12$abc/eyJabc.def.ghi"

    assert [{0, plen, "PROFILE"}, {pstart, slen, :secret}] = Patterns.spans(text)
    assert pstart == plen
    assert pstart + slen == byte_size(text)

    # A KSeF number inside the second of two e-mail addresses does
    # not fuse the two addresses into one alias.
    text =
      "https://github.com/jan@example.com,1234567802-20260115-A1B2C3D4E5F6-AB@example.com"

    assert [{_, _, "EMAIL"}, {_, _, "EMAIL"}] = Patterns.spans(text)
  end

  test "KSeF look-alikes and similar identifiers stay readable" do
    # Truncated checksum, a 13-character technical part, a short prefix and
    # a letter glued to the number are not masked whole. The M prefix
    # keeps the digit segment out of the phone and TAX_ID patterns, so
    # only the KSeF shape is on trial here.
    assert [] = Patterns.spans("M123456789-20260115-A1B2C3D4E5F6-A")
    assert [] = Patterns.spans("M123456789-20260115-A1B2C3D4E5F67-AB")
    assert [] = Patterns.spans("M12345678-20260115-A1B2C3D4E5F6-AB")
    # Glued to a letter it is no KSeF span (the whole token may still
    # fall under the random-token secret pattern).
    refute Enum.any?(Patterns.spans("xM123456789-20260115-A1B2C3D4E5F6-AB"), fn {_, _, type} ->
             type == "KSEF"
           end)

    # A UUID, a SHA-256 hash, a timestamp and a KSeF session reference
    # number (which carries no NIP) are not KSeF invoice numbers.
    assert [] = Patterns.spans("1b4e28ba-2fa1-11d2-883f-0016d3cca427")
    assert [] = Patterns.spans("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert [] = Patterns.spans("2026-01-15T09:12:44Z")
    assert [] = Patterns.spans("20251021-SO-2052F4C000-3348176F2C-53")
  end

  test "long text with KSeF near misses stays unmatched, a real number at the end is found" do
    filler = String.duplicate("M123456789-20260115-A1B2C3D4E5F6-A x1234567890-2026\n", 12_000)
    assert [] = Patterns.spans(filler)
    ksef = "1234567802-20260115-A1B2C3D4E5F6-AB"
    assert [{at, len, "KSEF"}] = Patterns.spans(filler <> ksef)
    assert at == byte_size(filler)
    assert len == byte_size(ksef)
  end
end
