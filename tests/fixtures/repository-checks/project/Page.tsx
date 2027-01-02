export function Page({ down }: { down: boolean }) {
  if (down) return <p role="alert">Parcel Portal is down</p>;
  return <button aria-label="Open the depot" title={`Parcel ${down ? "late" : "on time"}`}>Open</button>;
}
