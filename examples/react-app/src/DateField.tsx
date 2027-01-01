import * as Popover from "@radix-ui/react-popover";
import { format, parseISO } from "date-fns";
import { useState } from "react";
import { DayPicker } from "react-day-picker";

type Field = { label: string; value: string; onChange: (value: string) => void };

/** A day to pick with the mouse or the keyboard. Its value is text such as 2027-01-31, or "" for none. Don't use toISOString()
 *  for that: east of Greenwich it gives the day before. */
export function DateField({ label, value, onChange }: Field) {
  const [open, setOpen] = useState(false);
  const day = value ? parseISO(value) : undefined;
  const pick = (picked?: Date) => {
    onChange(picked ? format(picked, "yyyy-MM-dd") : "");
    setOpen(false);
  };
  return (
    <div className="grid">
      {label}
      <Popover.Root open={open} onOpenChange={setOpen}>
        <Popover.Trigger
          type="button"
          className="border p-1 text-left"
          aria-label={`${label}: ${value || "no day"}`}
        >
          {value || "Choose a day"}
        </Popover.Trigger>
        <Popover.Content aria-label={label} className="rounded-lg border bg-white p-3 shadow-lg">
          {/* eslint-disable-next-line jsx-a11y/no-autofocus -- A person opened this box, and the keyboard works in it at once. */}
          <DayPicker mode="single" autoFocus selected={day} defaultMonth={day} onSelect={pick} />
        </Popover.Content>
      </Popover.Root>
    </div>
  );
}
