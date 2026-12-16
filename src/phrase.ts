import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { bytesToHex, hexToBytes } from "./bytes.js";

/** A 32-byte seed (hex) as the 24-word BIP39 recovery phrase. Same wordlist and entropy as the desktop's identity crate. */
export function seedToPhrase(seedHex: string): string {
  const seed = hexToBytes(seedHex);
  if (seed.length !== 32) throw new TypeError("a seed is 32 bytes");
  return entropyToMnemonic(seed, wordlist);
}

/** A 24-word recovery phrase back to the 32-byte seed (hex). Throws on a bad word or checksum. */
export function phraseToSeed(phrase: string): string {
  const entropy = mnemonicToEntropy(phrase.trim(), wordlist);
  if (entropy.length !== 32) throw new TypeError("the phrase did not decode to a 32-byte seed");
  return bytesToHex(entropy);
}

export function validatePhrase(phrase: string): boolean {
  return validateMnemonic(phrase.trim(), wordlist);
}
