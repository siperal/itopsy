// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { Messages } from "./i18n";

// Capitalize first letter
export const capitalize = (str: string): string => {
  if (!str) return "";
  return str.charAt(0).toUpperCase() + str.slice(1);
};

// Catch unknown error
export function catchError(
  err: unknown,
  setError: React.Dispatch<React.SetStateAction<string | undefined>>,
) {
  if (err instanceof Error) {
    setError(err.message); // Standard Error object
  } else {
    setError(String(err)); // Fallback for raw thrown strings or objects
  }
}

/** Text for a failed request: the API's message, or ours when it could not be reached. */
export function failureText(err: unknown, t: Messages): string {
  if (err instanceof TypeError) return t.common.network; // fetch() itself failed
  return err instanceof Error ? err.message : String(err);
}

/** Readable name of an object key; `labels` is `props` of lib/i18n. */
export function formatObjectKV(
  input: string,
  labels: Record<string, string>,
): string {
  // Handle empty string
  if (input.length === 0) return input;
  const key = input.toLowerCase();
  const known = Object.hasOwn(labels, key) ? labels[key] : undefined;
  if (known) return known;

  // Condition 2: If length is 2, capitalize all of it
  if (input.length === 2) {
    return input.toUpperCase();
  }

  // Condition 1: Capitalize first letter
  const result = input.charAt(0).toUpperCase() + input.slice(1);

  // Condition 3: Split at capital characters (excluding first and last position)
  // Build the result character by character
  let formatted = result.charAt(0);

  for (let i = 1; i < result.length; i++) {
    const char = result.charAt(i);
    const isLastChar = i === result.length - 1;

    // If it's a capital letter, not the first, and not the last, add a space before it
    if (
      char === char.toUpperCase() &&
      char !== char.toLowerCase() &&
      !isLastChar
    ) {
      formatted += " " + char;
    } else {
      formatted += char;
    }
  }

  return formatted;
}
