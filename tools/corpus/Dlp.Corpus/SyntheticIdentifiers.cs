// Dlp.Corpus / SyntheticIdentifiers.cs
// Purpose: generators for fictitious but structurally valid identifiers (REV7.2 4.2: "No real
// personal data is used at any stage"): Egyptian NIDs, IBANs, mobiles, Visa numbers, plus
// deliberately invalid look-alikes for the false-positive corpus. Deterministic for a given seed.

using System.Globalization;
using System.Text;

namespace Dlp.Corpus;

/// <summary>Seeded generator of synthetic identifiers.</summary>
public sealed class SyntheticIdentifiers
{
    private static readonly int[] Governorates =
        [1, 2, 3, 4, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29, 31, 32, 33, 34, 35, 88];

    private readonly Random _random;

    /// <summary>Creates a generator.</summary>
    /// <param name="seed">Seed; equal seeds give equal output.</param>
    public SyntheticIdentifiers(int seed) => _random = new Random(seed);

    /// <summary>
    /// Returns a structurally valid NID: century 2 or 3, a real birth date between 1940 and 2005,
    /// a valid governorate, a sequence number and an arbitrary final digit.
    /// </summary>
    /// <returns>Fourteen ASCII digits.</returns>
    public string ValidNid()
    {
        int year = _random.Next(1940, 2006);
        int month = _random.Next(1, 13);
        int day = _random.Next(1, DateTime.DaysInMonth(year, month) + 1);
        int century = year >= 2000 ? 3 : 2;
        int governorate = Governorates[_random.Next(Governorates.Length)];
        int sequence = _random.Next(0, 10000);
        int check = _random.Next(0, 10);
        return string.Create(CultureInfo.InvariantCulture,
            $"{century}{year % 100:D2}{month:D2}{day:D2}{governorate:D2}{sequence:D4}{check}");
    }

    /// <summary>Returns a 14-digit number that is not a valid NID (bad century, month or governorate).</summary>
    /// <returns>Fourteen ASCII digits.</returns>
    public string InvalidNid()
    {
        string valid = ValidNid();
        return _random.Next(3) switch
        {
            0 => "1" + valid[1..],                       // century digit 1 does not exist
            1 => valid[..3] + "13" + valid[5..],          // month 13
            _ => valid[..7] + "77" + valid[9..],          // governorate 77 does not exist
        };
    }

    /// <summary>Returns a valid Egyptian IBAN: EG, mod-97 check digits and 25 random digits.</summary>
    /// <returns>29-character IBAN without spaces.</returns>
    public string ValidIban()
    {
        string bban = Digits(25);
        int remainder = Mod97(bban + "1416" + "00"); // E=14, G=16, check digits 00
        int check = 98 - remainder;
        return string.Create(CultureInfo.InvariantCulture, $"EG{check:D2}{bban}");
    }

    /// <summary>Returns an IBAN-shaped string whose check digits are wrong.</summary>
    /// <returns>29-character string.</returns>
    public string InvalidIban()
    {
        string valid = ValidIban();
        int check = int.Parse(valid.AsSpan(2, 2), CultureInfo.InvariantCulture);
        int wrong = (check % 97) + 1;
        return string.Create(CultureInfo.InvariantCulture, $"EG{wrong:D2}{valid[4..]}");
    }

    /// <summary>Returns a valid Egyptian mobile number in national format (01[0125] + 8 digits).</summary>
    /// <returns>Eleven ASCII digits.</returns>
    public string ValidMobile() => "01" + "0125"[_random.Next(4)] + Digits(8);

    /// <summary>Returns an 11-digit number starting 013 or 014 (not an Egyptian mobile prefix).</summary>
    /// <returns>Eleven ASCII digits.</returns>
    public string InvalidMobile() => "01" + "3467"[_random.Next(4)] + Digits(8);

    /// <summary>Returns a 16-digit Visa number with a valid Luhn digit.</summary>
    /// <returns>Sixteen ASCII digits.</returns>
    public string ValidVisa()
    {
        string body = "4" + Digits(14);
        return body + LuhnCheckDigit(body);
    }

    /// <summary>Returns a 16-digit Visa-prefixed number with a wrong Luhn digit.</summary>
    /// <returns>Sixteen ASCII digits.</returns>
    public string InvalidVisa()
    {
        string valid = ValidVisa();
        int last = valid[^1] - '0';
        return valid[..^1] + (char)('0' + ((last + 1) % 10));
    }

    /// <summary>Returns <paramref name="count"/> random ASCII digits.</summary>
    /// <param name="count">Number of digits.</param>
    /// <returns>Digits.</returns>
    public string Digits(int count)
    {
        var builder = new StringBuilder(count);
        for (int i = 0; i < count; i++)
        {
            builder.Append((char)('0' + _random.Next(10)));
        }

        return builder.ToString();
    }

    /// <summary>Picks a random element.</summary>
    /// <typeparam name="T">Element type.</typeparam>
    /// <param name="items">Candidates.</param>
    /// <returns>One element.</returns>
    public T Pick<T>(IReadOnlyList<T> items) => items[_random.Next(items.Count)];

    /// <summary>Returns a random integer in [min, max).</summary>
    /// <param name="min">Inclusive lower bound.</param>
    /// <param name="max">Exclusive upper bound.</param>
    /// <returns>The integer.</returns>
    public int Next(int min, int max) => _random.Next(min, max);

    /// <summary>Computes the Luhn check digit for <paramref name="body"/>.</summary>
    /// <param name="body">Digits without the check digit.</param>
    /// <returns>The check digit character.</returns>
    private static char LuhnCheckDigit(string body)
    {
        int sum = 0;
        bool doubleIt = true;
        for (int i = body.Length - 1; i >= 0; i--)
        {
            int d = body[i] - '0';
            if (doubleIt)
            {
                d *= 2;
                if (d > 9)
                {
                    d -= 9;
                }
            }

            sum += d;
            doubleIt = !doubleIt;
        }

        return (char)('0' + ((10 - (sum % 10)) % 10));
    }

    /// <summary>Computes a decimal string modulo 97.</summary>
    /// <param name="digits">Decimal digits.</param>
    /// <returns>Remainder.</returns>
    private static int Mod97(string digits)
    {
        int remainder = 0;
        foreach (char c in digits)
        {
            remainder = ((remainder * 10) + (c - '0')) % 97;
        }

        return remainder;
    }
}
