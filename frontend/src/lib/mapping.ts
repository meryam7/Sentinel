import type { FieldMapping, MappingColumn, MappingField, MappingPreview } from "./types";

export type Choices = Record<string, string>; // column name to field name, "" when it is not imported

export const initialChoices = (p: MappingPreview): Choices =>
  Object.fromEntries(p.columns.map((c) => [c.name, c.suggestion?.field ?? ""]));

/** The server repeats every check; this one gives feedback while choosing. */
export function review(p: MappingPreview, choices: Choices) {
  const columns = new Map<string, MappingColumn[]>();
  for (const c of p.columns) if (choices[c.name]) columns.set(choices[c.name], [...(columns.get(choices[c.name]) ?? []), c]);
  const missing = p.fields.filter((f) => f.required && !columns.has(f.name));
  const anyOf = p.fields.filter((f) => f.any_of);
  const needsOne = anyOf.length > 0 && !anyOf.some((f) => columns.has(f.name));
  const errors: Record<string, string> = {};
  const warnings: Record<string, string> = {};
  for (const field of p.fields) {
    const used = columns.get(field.name) ?? [];
    for (const c of used) {
      const share = c.checks[field.name];
      if (used.length > 1) {
        errors[c.name] = `${field.label} is also chosen for “${used.find((o) => o !== c)!.name}”. Each field can be used once.`;
      } else if (field.required && c.empty) errors[c.name] = "This column has no values.";
      else if (share === 0 && field.strict) errors[c.name] = `None of these values can be read as ${field.label.toLowerCase()}.`;
      else if (share !== undefined && share < 1) {
        warnings[c.name] = share === 0 ? `These values do not look like ${field.label.toLowerCase()} and will be left empty.`
          : `About ${Math.max(1, Math.round((1 - share) * 100))}% of the sampled values cannot be read as ${field.label.toLowerCase()}${field.strict ? "; those records will be rejected" : ""}.`;
      }
    }
  }
  return { missing, needsOne, anyOf, errors, warnings, date: columns.get("ts")?.[0],
    valid: !missing.length && !needsOne && !Object.keys(errors).length };
}

export function toMapping(p: MappingPreview, choices: Choices, order: string, timeColumn: string): FieldMapping {
  const date = p.columns.find((c) => choices[c.name] === "ts");
  return {
    columns: Object.fromEntries(p.columns.map((c) => [c.name, choices[c.name] || null])),
    date_order: date?.date_order === "ambiguous" ? (order as "day" | "month") : null,
    time_column: date?.date_only && timeColumn && !choices[timeColumn] ? timeColumn : null,
  };
}

export const optionGroups = (fields: MappingField[]) => ({
  required: fields.filter((f) => f.required), oneOf: fields.filter((f) => f.any_of && !f.required),
  optional: fields.filter((f) => !f.required && !f.any_of),
});
