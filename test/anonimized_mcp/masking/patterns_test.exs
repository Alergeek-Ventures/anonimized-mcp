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
end
