defmodule AnonimizedMcp.Masking.Identifiers do
  @moduledoc """
  Checksum validation for Polish identifiers (NIP, PESEL, REGON, ID card and
  passport numbers), IBAN/NRB account numbers, payment cards, and the
  fixed-shape checks for Polish vehicle plates and VINs. Detectors
  use it to tell real identifiers from arbitrary digit runs, and value checks
  use it to report validity without the value.
  """

  # Polish plate distinguishing marks (full voivodeship + powiat codes) from
  # the annexed table in the Regulation of the Minister of Infrastructure of
  # 8 November 2024 on vehicle registration and marking (Dz.U. 2024 poz. 1709,
  # załącznik nr 13), with the column-5 additions of Dz.U. 2025 poz. 939 and
  # Dz.U. 2026 poz. 891: 689 codes. A real prefix is what tells a plate from
  # an invoice or order number of the same shape (FV, ORD and PLN are not
  # codes; PO and WZ are, and are masked as plates).
  @distinguishers MapSet.new(~w(
    AA AB ABR ACI AD AE AF AG AGM AGR AGS AH AI AJ
    AK AKZ AL ALI ALS AM AMA AML AN AND AO AOR AOS AOT
    AP APA API APL APN APP APR APS APU APW APX APY APZ AR
    ARA AS ASC ASE ASI ASK ASZ AT AU AV AW AWE AWL AWY
    AX AY AZ AZU AZW AZY BAU BBI BGR BHA BI BIA BIB BKL
    BL BLM BMN BS BSE BSI BSK BSU BWM BZA CAL CB CBC CBR
    CBY CCE CCH CCM CG CGD CGR CIN CLI CMG CNA CRA CRY CSE
    CSW CT CTR CTU CW CWA CWL CZN DB DBA DBL DDZ DGL DGR
    DJ DJA DJE DKA DKL DL DLB DLE DLU DLW DMI DOA DOL DPL
    DSR DST DSW DTR DW DWL DWR DWW DX DZA DZG DZL EBE EBR
    ED EKU EL ELA ELC ELE ELW EOP EP EPA EPD EPI EPJ ERA
    ERW ES ESI ESK ETM EWE EWI EZD EZG FG FGW FKR FMI FNW
    FSD FSL FSU FSW FWS FZ FZA FZG FZI GA GBY GCH GCZ GD
    GDA GKA GKS GKW GKY GKZ GLE GMB GND GPU GS GSL GSP GST
    GSZ GTC GWE GWO IB IBE IBI IBL IBN IC ICI ICN ICZ ID
    IE IG IGL IH II IJ IJZ IK IKL IL ILU IM IMI IMY
    IO IPI IPS IR IRB IRC IRS IT ITA ITN ITR IW IWD IWZ
    IY IZ IZA IZO IZY JBA JBC JBR JCH JDA JGR JK JLI JMI
    JMY JN JNS JNT JOL JOS JPR JR JRA JRK JSU JT JTA JTT
    JWA JWI KBA KBC KBR KCH KDA KGR KK KLI KMI KMY KN KNS
    KNT KOL KOS KPR KR KRA KRK KSU KT KTA KTT KWA KWI LB
    LBI LBL LC LCH LHR LJA LKR LKS LLB LLE LLU LOP LPA LPU
    LRA LRY LSW LTM LU LUB LVB LWL LZ LZA MA MCH MCT MGN
    MGO MGS MJA MK MKA MKE MKL MKN MKO MKR MKS ML MLE MMI
    MN MNT MO MOB MOS MOT MOZ MP MPL MRA MSE MSL MSR MSZ
    MTU MWA MWL MWR MX MY MZ MZL NBA NBR NDZ NE NEB NEL
    NGI NGO NIL NKE NLI NMR NNI NNM NO NOE NOL NOP NOS NOT
    NOX NOZ NPI NSZ NWE OB OGL OK OKL OKR ONA ONX ONY OOL
    OP OPO OPR OST PA PCH PCT PGN PGO PGS PJA PK PKA PKE
    PKL PKN PKO PKR PKS PL PLE PMI PN PNT PO POB POS POT
    POZ PP PPL PRA PSE PSL PSR PSZ PTU PWA PWL PWR PX PY
    PZ PZL RBI RBR RDE RJA RJS RK RKL RKR RLA RLE RLS RLU
    RMI RNI RP RPR RPZ RRS RSA RSR RST RT RTA RZ RZE RZR
    RZZ SB SBE SBI SBL SBN SC SCI SCN SCZ SD SE SG SGL
    SH SI SJ SJZ SK SKL SL SLU SM SMI SMY SO SPI SPS
    SR SRB SRC SRS ST STA STN STR SW SWD SWZ SY SZ SZA
    SZO SZY TBU TJE TK TKA TKC TKI TKM TKN TKP TLW TOP TOS
    TPI TSA TSK TST TSZ VB VBA VBL VDZ VGL VGR VJ VJA VJE
    VKA VKL VL VLB VLE VLU VLW VMI VOA VOL VPL VSR VST VSW
    VTR VW VWL VWR VWW VX VZA VZG VZL WA WB WBR WCI WD
    WE WF WG WGM WGR WGS WH WI WJ WK WKZ WL WLI WLS
    WM WMA WML WN WND WO WOR WOS WOT WP WPA WPI WPL WPN
    WPP WPR WPS WPU WPW WPX WPY WPZ WR WRA WS WSC WSE WSI
    WSK WSZ WT WU WV WW WWE WWL WWY WX WY WZ WZU WZW
    WZY XA XBY XCH XCZ XD XDA XKA XKS XKW XKY XKZ XLE XMB
    XND XPU XS XSL XSP XST XSZ XTC XWE XWO YBI YBR YDE YJA
    YJS YK YKL YKR YLA YLE YLS YLU YMI YNI YP YPR YPZ YRS
    YSA YSR YST YT YTA YZ YZE YZR YZZ ZBI ZCH ZDR ZGL ZGR
    ZGY ZK ZKA ZKL ZKO ZLO ZMY ZPL ZPY ZS ZSD ZSL ZST ZSW
    ZSZ ZWA ZZ
  ))

  @voivodeship_letters ~w(A B C D E F G I J K L M N O P R S T V W X Y Z)

  @doc "Returns whether `value` alone is the distinguishing prefix of a plate (a district code, or a voivodeship letter and digit)."
  @spec plate_prefix?(String.t()) :: boolean()
  def plate_prefix?(value) do
    compact = value |> String.upcase() |> String.replace(~r/[\s\-\x{00A0}\x{202F}]/u, "")

    MapSet.member?(@distinguishers, compact) or
      (Regex.match?(~r/^[A-Z]\d$/, compact) and
         String.first(compact) in @voivodeship_letters)
  end

  @doc """
  Returns whether `value` is a Polish vehicle plate with a real
  distinguishing mark: a two-letter code plus a five-character serial
  starting with a digit (`WA 12345`, `KR 7XY12`), a three-letter code plus a
  four- or five-character serial mixing letters and digits (`WPI A123`,
  `WPI 12345`), or an individualized plate (voivodeship letter and digit,
  then a serial starting with a letter: `W0 AUTO1`). Spaces and hyphens
  between the mark and the serial are ignored.
  """
  @spec plate?(String.t()) :: boolean()
  def plate?(value) do
    compact = value |> String.upcase() |> String.replace(~r/[\s\-\x{00A0}\x{202F}]/u, "")

    cond do
      Regex.match?(~r/^[A-Z]{2}\d[A-Z0-9]{4}$/, compact) ->
        MapSet.member?(@distinguishers, String.slice(compact, 0, 2))

      Regex.match?(~r/^[A-Z]{3}[A-Z0-9]{4}$/, compact) ->
        tail = String.slice(compact, 3..-1//1)

        MapSet.member?(@distinguishers, String.slice(compact, 0, 3)) and
          Regex.match?(~r/[A-Z]/, tail) and Regex.match?(~r/\d/, tail)

      Regex.match?(~r/^[A-Z]{3}\d[A-Z0-9]{4}$/, compact) ->
        MapSet.member?(@distinguishers, String.slice(compact, 0, 3))

      # Individual plates (section 30(2)(4) of the regulation): the
      # voivodeship mark is a letter and a digit, then 3-5 letters, of
      # whose digits, if any, are the last one or two
      # characters, or a single digit followed by a final letter.
      Regex.match?(
        ~r/^[A-Z]\d(?:[A-Z]{3,5}|[A-Z]{2,4}\d|[A-Z]{1,3}\d[A-Z]|[A-Z]{1,3}\d{2})$/,
        compact
      ) ->
        String.first(compact) in @voivodeship_letters

      true ->
        false
    end
  end

  @vin_weights [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]

  @vin_values %{
    ?A => 1,
    ?B => 2,
    ?C => 3,
    ?D => 4,
    ?E => 5,
    ?F => 6,
    ?G => 7,
    ?H => 8,
    ?J => 1,
    ?K => 2,
    ?L => 3,
    ?M => 4,
    ?N => 5,
    ?P => 7,
    ?R => 9,
    ?S => 2,
    ?T => 3,
    ?U => 4,
    ?V => 5,
    ?W => 6,
    ?X => 7,
    ?Y => 8,
    ?Z => 9
  }

  @doc """
  Returns whether `value` is a VIN (ISO 3779): 17 characters without I, O or
  Q, with at least one letter and one digit, and either a numeric serial
  tail (the last four characters) or a valid check digit at position 9.
  """
  @spec vin?(String.t()) :: boolean()
  def vin?(value) do
    compact = value |> String.trim() |> String.upcase()

    String.match?(compact, ~r/^[A-HJ-NPR-Z0-9]{17}$/) and
      Regex.match?(~r/[A-Z]/, compact) and Regex.match?(~r/\d/, compact) and
      (String.match?(compact, ~r/\d{4}$/) or vin_check_digit?(compact))
  end

  defp vin_check_digit?(compact) do
    sum =
      compact
      |> String.to_charlist()
      |> Enum.zip(@vin_weights)
      |> Enum.reduce(0, fn {c, w}, acc -> acc + Map.get(@vin_values, c, c - ?0) * w end)

    expected = if rem(sum, 11) == 10, do: "X", else: Integer.to_string(rem(sum, 11))
    String.at(compact, 8) == expected
  end

  @doc "Returns whether `value` is a NIP with a valid checksum (digits only, optional PL prefix)."
  @spec nip?(String.t()) :: boolean()
  def nip?(value) do
    case digits(String.replace_prefix(value, "PL", "")) do
      [_, _, _, _, _, _, _, _, _, check] = d ->
        weighted(d, [6, 5, 7, 2, 3, 4, 5, 6, 7]) |> rem(11) == check

      _ ->
        false
    end
  end

  @doc "Returns whether `value` is a PESEL with a valid checksum."
  @spec pesel?(String.t()) :: boolean()
  def pesel?(value) do
    case digits(value) do
      [_, _, _, _, _, _, _, _, _, _, check] = d ->
        rem(10 - rem(weighted(d, [1, 3, 7, 9, 1, 3, 7, 9, 1, 3]), 10), 10) == check

      _ ->
        false
    end
  end

  @doc "Returns whether `value` is a 9 or 14 digit REGON with a valid checksum."
  @spec regon?(String.t()) :: boolean()
  def regon?(value) do
    case digits(value) do
      [_, _, _, _, _, _, _, _, check] = d ->
        regon_check(d, [8, 9, 2, 3, 4, 5, 6, 7], check)

      [_, _, _, _, _, _, _, _, _, _, _, _, _, check] = d ->
        regon_check(d, [2, 4, 8, 5, 0, 9, 7, 3, 6, 1, 2, 4, 8], check)

      _ ->
        false
    end
  end

  @doc """
  Returns whether `value` is an IBAN with a valid mod-97 checksum. A bare
  26-digit NRB is checked as a Polish IBAN.
  """
  @spec iban?(String.t()) :: boolean()
  def iban?(value) do
    compact = value |> String.replace(" ", "") |> String.upcase()

    compact =
      if String.match?(compact, ~r/^\d{26}$/), do: "PL" <> compact, else: compact

    with true <- String.match?(compact, ~r/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/),
         {head, rest} = String.split_at(compact, 4) do
      (rest <> head)
      |> String.to_charlist()
      |> Enum.map_join(fn
        c when c in ?0..?9 -> <<c>>
        c -> Integer.to_string(c - ?A + 10)
      end)
      |> String.to_integer()
      |> rem(97) == 1
    end
  end

  @doc """
  Returns whether `value` is a Polish ID card number (`ABA300000`): three
  letters and six digits, the first digit checking the rest with weights
  7, 3, 1 and letters counted from A=10. A space after the letters is allowed.
  """
  @spec id_card?(String.t()) :: boolean()
  def id_card?(value), do: document?(value, ~r/^[A-Z]{3}\d{6}$/, [7, 3, 1, 9, 7, 3, 1, 7, 3])

  @doc """
  Returns whether `value` is a Polish passport number (`CC7999486`): two
  letters and seven digits, the first digit checking the rest the same way.
  A space after the letters is allowed.
  """
  @spec passport?(String.t()) :: boolean()
  def passport?(value), do: document?(value, ~r/^[A-Z]{2}\d{7}$/, [7, 3, 9, 1, 7, 3, 1, 7, 3])

  @doc """
  Returns whether `value` (digits, optionally grouped by spaces or hyphens)
  is a payment card number: a known issuer prefix and length, and a valid
  Luhn checksum. The prefix check keeps millisecond timestamps, barcodes
  and `20241018120000_` migration versions out.
  """
  @spec card?(String.t()) :: boolean()
  def card?(value) do
    compact = String.replace(value, [" ", "-"], "")
    d = digits(compact)
    length(d) in card_lengths(compact) and luhn(d) == 0
  end

  # Visa, Amex, Diners/JCB, Mastercard, Maestro/Discover/UnionPay. Lengths
  # are the ones in use, so EAN-13 barcodes (590...) stay readable.
  defp card_lengths("4" <> _), do: [16, 19]
  defp card_lengths("34" <> _), do: [15]
  defp card_lengths("37" <> _), do: [15]
  defp card_lengths("3" <> _), do: 14..19
  defp card_lengths("5" <> <<c>> <> _) when c in ?1..?5, do: [16]
  defp card_lengths("5" <> _), do: 16..19
  defp card_lengths("6" <> _), do: 16..19

  defp card_lengths("2" <> _ = value) do
    case Integer.parse(String.slice(value, 0, 4)) do
      {prefix, ""} when prefix in 2221..2720 -> [16]
      _ -> []
    end
  end

  defp card_lengths(_), do: []

  defp luhn(digits) do
    digits
    |> Enum.reverse()
    |> Enum.with_index()
    |> Enum.map(fn
      {d, i} when rem(i, 2) == 1 and d > 4 -> d * 2 - 9
      {d, i} when rem(i, 2) == 1 -> d * 2
      {d, _} -> d
    end)
    |> Enum.sum()
    |> rem(10)
  end

  # The check digit has weight 9, which is -1 mod 10, so the whole sum is 0.
  defp document?(value, shape, weights) do
    compact = String.replace(value, " ", "", global: false)

    String.match?(compact, shape) and
      compact
      |> String.to_charlist()
      |> Enum.map(fn
        c when c in ?0..?9 -> c - ?0
        c -> c - ?A + 10
      end)
      |> weighted(weights)
      |> rem(10) == 0
  end

  defp regon_check(digits, weights, check) do
    sum = weighted(digits, weights) |> rem(11)
    rem(sum, 10) == check
  end

  defp digits(value) do
    if String.match?(value, ~r/^\d+$/),
      do: value |> String.graphemes() |> Enum.map(&String.to_integer/1),
      else: []
  end

  defp weighted(digits, weights),
    do: digits |> Enum.zip(weights) |> Enum.map(fn {d, w} -> d * w end) |> Enum.sum()
end
