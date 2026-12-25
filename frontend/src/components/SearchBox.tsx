import { useEffect, useState } from "react";
import { Input } from "./ui";

/** Applies on Enter or on leaving the field, so that typing does not send a request per key. */
export function SearchBox({ value, onSearch, label, className }: {
  value: string; onSearch: (v: string) => void; label: string; className?: string;
}) {
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  const apply = () => { if (text.trim() !== value) onSearch(text.trim()); };
  return (
    <form role="search" className={className} onSubmit={(e) => { e.preventDefault(); apply(); }}>
      <Input type="search" aria-label={label} placeholder={label} value={text} maxLength={200}
        onChange={(e) => { setText(e.target.value); if (!e.target.value && value) onSearch(""); }} onBlur={apply} />
    </form>
  );
}
