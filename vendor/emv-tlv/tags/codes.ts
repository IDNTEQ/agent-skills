/** ISO 3166-1 numeric country and ISO 4217 numeric currency lookups (common subset, not a full table). */
export const COUNTRY_N: Record<string, string> = {
  '036': 'Australia', '076': 'Brazil', '124': 'Canada', '156': 'China',
  '250': 'France', '276': 'Germany', '356': 'India', '392': 'Japan',
  '484': 'Mexico', '528': 'Netherlands', '554': 'New Zealand', '620': 'Portugal',
  '643': 'Russia', '710': 'South Africa', '724': 'Spain', '752': 'Sweden',
  '756': 'Switzerland', '826': 'United Kingdom', '840': 'United States',
  '032': 'Argentina', '152': 'Chile', '170': 'Colombia', '604': 'Peru',
  '858': 'Uruguay', '862': 'Venezuela',
};

export const CURRENCY_N: Record<string, string> = {
  '036': 'AUD', '096': 'BND', '124': 'CAD', '156': 'CNY', '203': 'CZK',
  '208': 'DKK', '344': 'HKD', '356': 'INR', '392': 'JPY', '410': 'KRW',
  '484': 'MXN', '554': 'NZD', '578': 'NOK', '643': 'RUB', '710': 'ZAR',
  '752': 'SEK', '756': 'CHF', '826': 'GBP', '840': 'USD', '978': 'EUR',
  '986': 'BRL', '032': 'ARS', '152': 'CLP', '170': 'COP', '604': 'PEN',
  '858': 'UYU',
};

/**
 * ISO 4217 minor-unit exponent for the currencies in CURRENCY_N: 2 unless
 * listed here. Unknown currencies return undefined so no decimal position is
 * invented for them.
 */
const CURRENCY_EXP_0 = new Set(['392', '410', '152']); // JPY, KRW, CLP

export function currencyExponent(numeric: string): number | undefined {
  if (!CURRENCY_N[numeric]) return undefined;
  return CURRENCY_EXP_0.has(numeric) ? 0 : 2;
}

export function countryName(numeric: string): string | undefined {
  return COUNTRY_N[numeric];
}
export function currencyCode(numeric: string): string | undefined {
  return CURRENCY_N[numeric];
}

/**
 * Transaction types: the first two digits of the ISO 8583:1987 processing code (DE 3), which EMV
 * tag 9C carries (EMV 4.4 Book 3 Annex A). Common values only; networks define more.
 */
export const TRANSACTION_TYPE: Record<string, string> = { '00': 'goods and services', '01': 'cash withdrawal', '09': 'goods with cash back', '20': 'refund / return', '30': 'balance inquiry', '40': 'transfer' };
export function transactionTypeName(code: string): string | undefined {
  return TRANSACTION_TYPE[code];
}
